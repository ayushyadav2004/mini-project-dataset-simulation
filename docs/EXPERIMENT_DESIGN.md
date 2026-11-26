# Experiment Design

Phase 2 creates an initial development dataset from 16 independent simulation runs:
10 training runs, 3 validation runs, and 3 test runs. Runs are assigned strictly by
`simulation_run_id` and use independent deterministic seeds. Split reports include
flow-level and packet-level class and synthetic-pattern distributions.

This small synthetic dataset is for implementation and pipeline development, not final
research evidence. The configured 70/30 benign-to-pattern ratio is not a claim about
real-world traffic prevalence. Validation and test metrics from these runs should not
be presented as generalizable performance estimates.

The private endpoint and port allocation is intentionally reused between runs, and
deterministic traffic templates can yield byte-identical sessions across the
run-separated splits. Those splits are suitable for development smoke checks only;
they do not establish generalization to unseen 5-tuples, endpoint topologies, or
scenario templates. A stronger evaluation must reserve topology and traffic-template
groups, rather than relying on `simulation_run_id` separation alone.

Fixed flow-only, multirepresentation, and adaptive-acquisition comparisons require
separate run groups and identical feature definitions. Phase 2 does not train models or
implement adaptive acquisition.
