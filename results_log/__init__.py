"""P6 result logging: schema-v1 run records for the metrics dashboard (docs/dashboard.md)."""
from .projection import (SCHEMA_VERSION, is_eligible, model_identity, operational_cohort,
                         operational_record)
from .store import append_once, append_record, record_copy, results_path

__all__ = ["SCHEMA_VERSION", "is_eligible", "model_identity", "operational_cohort",
           "operational_record", "append_once", "append_record", "record_copy", "results_path"]
