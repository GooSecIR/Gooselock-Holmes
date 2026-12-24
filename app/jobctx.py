"""Context variable linking work done by the worker to its job row."""
from contextvars import ContextVar

current_job_id = ContextVar("current_job_id", default=None)


def get_current_job_id():
    return current_job_id.get()
