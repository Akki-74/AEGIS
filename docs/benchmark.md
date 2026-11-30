# Correlation benchmark

Synthetic replay v1 contains 8 alerts, 3 adjudicated cases and 5 evidence links. The correlation window is 30 minutes with a 10-minute inactivity gap.

| Method | Incidents | False merge pairs | False split pairs | Extra links | Missed links | Link precision | Link recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| AEGIS | 4 | 0 | 3 | 0 | 1 | 100.0% | 80.0% |
| Time only | 1 | 20 | 0 | 23 | 0 | 17.9% | 100.0% |

| Legacy fixture replay | Records | Incidents | Compression ratio |
|---|---:|---:|---:|
| Full chain | 20 | 1 | 20 to 1 |
| Full chain and admin | 22 | 2 | 11 to 1 |

See [methodology](methodology.md) for data provenance, definitions and reproduction commands.
