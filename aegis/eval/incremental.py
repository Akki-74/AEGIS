"""Compare paged ingestion of independent endpoints with a one-shot replay."""
import argparse
import json
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from aegis.cases import fingerprint
from aegis.workbench import CaseStore


def signatures(store):
    return sorted(fingerprint({k: v for k, v in case.items() if k not in {"incident_id", "revision"}})
                  for case in store.incidents())


def benchmark(hosts=100, alerts_per_host=10, hosts_per_batch=5):
    if min(hosts, alerts_per_host, hosts_per_batch) < 1:
        raise ValueError("All workload sizes must be positive")
    start = datetime(2025, 1, 1, tzinfo=UTC)
    records = [{"hostname": f"endpoint-{h}", "process_guid": f"process-{h}",
                "timestamp": (start + timedelta(seconds=n)).isoformat(), "source_record_id": f"{h}/{n}",
                "rule_id": "benchmark"} for h in range(hosts) for n in range(alerts_per_host)]
    size = hosts_per_batch * alerts_per_host
    with tempfile.TemporaryDirectory() as d:
        paged, single = CaseStore(Path(d)/"paged.db"), CaseStore(Path(d)/"single.db")
        examined = rebuilt = batches = disjoint = 0
        clock = time.perf_counter()
        for offset in range(0, len(records), size):
            batch = records[offset:offset + size]
            stats = paged.replay(batch)["correlation_work"]
            examined += stats["alerts_processed"]
            rebuilt += offset + len(batch)
            disjoint += stats["strategy"] == "disjoint_batch"
            batches += 1
        elapsed = time.perf_counter() - clock
        single.replay(records)
        if signatures(paged) != signatures(single):
            raise ValueError("Partitioned ingestion differs from one-shot case evidence")
        return {"input_alerts": len(records), "hosts": hosts, "batches": batches, "disjoint_batches": disjoint,
                "alerts_processed": examined, "full_rebuild_alert_visits": rebuilt,
                "cases": len(paged.incidents()), "one_shot_equivalent": True, "paged_seconds": round(elapsed, 3)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hosts", type=int, default=100)
    parser.add_argument("--alerts-per-host", type=int, default=10)
    parser.add_argument("--hosts-per-batch", type=int, default=5)
    print(json.dumps(benchmark(**vars(parser.parse_args())), indent=2))
