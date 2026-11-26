from __future__ import annotations

import hashlib
import itertools
from pathlib import Path

from src.config.loader import load_yaml
from src.simulation.signatures import stable_identifier


def load_experiment_catalogs(config_root: str | Path = "configs") -> tuple[dict, dict, dict]:
    config_root = Path(config_root)
    group_catalog = load_yaml(config_root / "topology_profile_groups.yaml")
    template_catalog = load_yaml(config_root / "scenario_templates.yaml")
    pilot_config = load_yaml(config_root / "phase2_topology_profile_pilot.yaml")
    return group_catalog, template_catalog, pilot_config


def resolve_topology(topology: dict) -> dict:
    subnet_octet = int(topology["subnet_octet"])
    services = {
        "web": f"10.{subnet_octet}.0.10",
        "dns": f"10.{subnet_octet}.0.53",
        "file": f"10.{subnet_octet}.0.20",
        "monitor": f"10.{subnet_octet}.0.99",
    }
    clients = [
        f"10.{subnet_octet}.0.{101 + index}"
        for index in range(int(topology["client_count"]))
    ]
    client_services = {}
    for raw_index, service_names in topology["client_services"].items():
        index = int(raw_index)
        if not 0 <= index < len(clients):
            raise ValueError(f"{topology['id']} has invalid client index {index}")
        unknown = set(service_names) - set(services)
        if unknown:
            raise ValueError(f"{topology['id']} has unknown services: {sorted(unknown)}")
        client_services[clients[index]] = list(service_names)
    if set(client_services) != set(clients):
        raise ValueError(f"{topology['id']} must define reachability for every client")
    return {
        "clients": clients,
        "services": services,
        "client_services": client_services,
    }


def _fingerprint(prefix: str, config: dict) -> str:
    return stable_identifier(prefix, config)


def _validate_catalog_distinctness(group_catalog: dict, template_catalog: dict) -> None:
    topology_shapes = {}
    for topology in group_catalog["topologies"]:
        shape = tuple(
            sorted(
                tuple(sorted(services))
                for services in topology["client_services"].values()
            )
        )
        if shape in topology_shapes:
            raise ValueError(
                "Topologies must differ in client/service structure, not only "
                f"addresses: {topology_shapes[shape]} and {topology['id']}"
            )
        topology_shapes[shape] = topology["id"]

    profile_shapes = {}
    for profile in group_catalog["traffic_profiles"]:
        shape = _fingerprint(
            "profile-shape",
            {key: value for key, value in profile.items() if key != "id"},
        )
        if shape in profile_shapes:
            raise ValueError(
                "Traffic profiles must differ behaviorally, not only by ID: "
                f"{profile_shapes[shape]} and {profile['id']}"
            )
        profile_shapes[shape] = profile["id"]

    template_shapes = {}
    for template_set_id, template_set in template_catalog["template_sets"].items():
        shape = _fingerprint("template-shape", template_set)
        if shape in template_shapes:
            raise ValueError(
                "Template sets must differ behaviorally, not only by ID: "
                f"{template_shapes[shape]} and {template_set_id}"
            )
        template_shapes[shape] = template_set_id


def build_pilot_assignments(
    group_catalog: dict,
    template_catalog: dict,
    pilot_config: dict,
) -> list[dict]:
    _validate_catalog_distinctness(group_catalog, template_catalog)
    topologies = {item["id"]: item for item in group_catalog["topologies"]}
    profiles = {item["id"]: item for item in group_catalog["traffic_profiles"]}
    templates = template_catalog["template_sets"]
    expected_topologies = int(pilot_config["pilot"]["topology_group_ids_per_split"])
    expected_profiles = int(pilot_config["pilot"]["traffic_profile_group_ids_per_split"])
    replicates = int(pilot_config["pilot"]["replicates_per_cell"])
    if expected_topologies < 1 or expected_profiles < 1 or replicates < 1:
        raise ValueError("Pilot matrix dimensions and replicates must be positive")

    assigned: dict[str, dict[str, set[str]]] = {
        "topology": {},
        "profile": {},
        "template": {},
    }
    assignments = []
    run_number = 0
    for split, matrix in pilot_config["matrix"].items():
        topology_ids = list(matrix["topology_ids"])
        profile_ids = list(matrix["profile_ids"])
        if len(topology_ids) != expected_topologies:
            raise ValueError(f"{split} must hold out exactly {expected_topologies} topologies")
        if len(profile_ids) != expected_profiles:
            raise ValueError(f"{split} must hold out exactly {expected_profiles} profiles")
        if len(set(topology_ids)) != len(topology_ids) or len(set(profile_ids)) != len(profile_ids):
            raise ValueError(f"{split} matrix contains duplicate group IDs")
        if set(topology_ids) - set(topologies) or set(profile_ids) - set(profiles):
            raise ValueError(f"{split} matrix references an unknown group")
        template_set_ids = {profiles[profile_id]["template_set"] for profile_id in profile_ids}
        if len(template_set_ids) != 1:
            raise ValueError(f"{split} must use one distinct template set")
        template_set_id = next(iter(template_set_ids))
        if template_set_id not in templates:
            raise ValueError(f"Unknown template set {template_set_id}")

        split_ids = {
            "topology": {
                _fingerprint("topology-group", resolve_topology(topologies[group_id]))
                for group_id in topology_ids
            },
            "profile": {
                _fingerprint(
                    "traffic-profile-group",
                    {key: value for key, value in profiles[group_id].items() if key != "id"},
                )
                for group_id in profile_ids
            },
            "template": {
                _fingerprint(
                    "template-family",
                    {"template_set": template_set_id, "family": family, "spec": spec},
                )
                for category in ("benign", "attacks")
                for family, spec in templates[template_set_id][category].items()
            },
        }
        for dimension, identifiers in split_ids.items():
            overlap = assigned[dimension].get(split, set()) & identifiers
            if overlap:
                raise ValueError(f"Duplicate {dimension} group within {split}")
            for other_split, other_ids in assigned[dimension].items():
                if other_split != split and identifiers & other_ids:
                    raise ValueError(
                        f"{dimension} groups cross {other_split}/{split}: "
                        f"{sorted(identifiers & other_ids)}"
                    )
            assigned[dimension][split] = identifiers

        for topology_id, profile_id in itertools.product(topology_ids, profile_ids):
            topology = topologies[topology_id]
            profile = profiles[profile_id]
            topology_config = resolve_topology(topology)
            topology_group_id = _fingerprint("topology-group", topology_config)
            profile_config = {key: value for key, value in profile.items() if key != "id"}
            profile_group_id = _fingerprint("traffic-profile-group", profile_config)
            cell_id = _fingerprint(
                "experiment-cell",
                {
                    "split": split,
                    "topology_group_id": topology_group_id,
                    "traffic_profile_group_id": profile_group_id,
                },
            )
            for replicate in range(replicates):
                seed_material = (
                    f"{pilot_config['master_seed']}|{cell_id}|{replicate}"
                ).encode("utf-8")
                seed = int.from_bytes(hashlib.sha256(seed_material).digest()[:4], "big")
                run_number += 1
                assignments.append(
                    {
                        "run_order": run_number,
                        "run_id": f"pilot-{split}-{run_number:03d}",
                        "split": split,
                        "topology_id": topology_id,
                        "topology_group_id": topology_group_id,
                        "topology_config_sha256": _fingerprint("topology-config", topology_config),
                        "topology_config": topology_config,
                        "traffic_profile_id": profile_id,
                        "traffic_profile_group_id": profile_group_id,
                        "traffic_profile_config_sha256": _fingerprint(
                            "traffic-profile-config", profile_config
                        ),
                        "traffic_profile": profile_config,
                        "template_set_id": template_set_id,
                        "template_set_group_id": _fingerprint(
                            "template-set", templates[template_set_id]
                        ),
                        "template_family_ids": template_provenance(
                            template_set_id, template_catalog
                        )["template_family_ids"],
                        "cell_id": cell_id,
                        "replicate": replicate,
                        "seed": seed,
                    }
                )
    expected_cells = len(pilot_config["matrix"]) * expected_topologies * expected_profiles
    if len(assignments) != expected_cells * replicates:
        raise ValueError("Pilot assignment count does not match the crossed matrix")
    return assignments


def template_provenance(template_set_id: str, template_catalog: dict) -> dict:
    template_set = template_catalog["template_sets"][template_set_id]
    return {
        "template_family_ids": {
            family: _fingerprint(
                "template-family",
                {"template_set": template_set_id, "family": family, "spec": spec},
            )
            for category in ("benign", "attacks")
            for family, spec in template_set[category].items()
        },
        "scenario_template_ids": {
            f"{category}:{family}": _fingerprint(
                "scenario-template",
                {"template_set": template_set_id, "category": category, "family": family, "spec": spec},
            )
            for category in ("benign", "attacks")
            for family, spec in template_set[category].items()
        },
    }


def validate_assignment_separation(assignments: list[dict]) -> None:
    dimensions = (
        "topology_group_id",
        "traffic_profile_group_id",
        "template_set_group_id",
    )
    split_values: dict[str, dict[str, set[str]]] = {}
    for assignment in assignments:
        split = assignment["split"]
        for dimension in dimensions:
            split_values.setdefault(dimension, {}).setdefault(split, set()).add(
                assignment[dimension]
            )
        split_values.setdefault("template_family_id", {}).setdefault(
            split, set()
        ).update(assignment["template_family_ids"].values())
    for dimension, partitions in split_values.items():
        split_names = sorted(partitions)
        for index, left in enumerate(split_names):
            for right in split_names[index + 1 :]:
                overlap = partitions[left] & partitions[right]
                if overlap:
                    raise ValueError(
                        f"{dimension} overlaps {left}/{right}: {sorted(overlap)}"
                    )
