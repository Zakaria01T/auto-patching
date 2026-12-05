"""P6 result logging: schema-v1 run records for the metrics dashboard (docs/dashboard.md)."""
from .projection import (SCHEMA_VERSION, evaluation_cohort, is_eligible, model_identity,
                         operational_cohort, operational_record, outcomes, utc_now)
from .store import append_once, append_record, record_copy, results_path

__all__ = ["SCHEMA_VERSION", "evaluation_cohort", "is_eligible", "model_identity", "operational_cohort",
           "operational_record", "outcomes", "utc_now", "append_once", "append_record", "record_copy", "results_path"]
