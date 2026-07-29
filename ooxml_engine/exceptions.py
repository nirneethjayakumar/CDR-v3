"""Exception hierarchy for OOXML graph construction and semantic validation."""


class GraphError(Exception):
    """Base exception for invalid PackageGraph operations."""


class DuplicateNodeError(GraphError):
    """Raised when an operation attempts to add an existing graph node."""


class DuplicateEdgeError(GraphError):
    """Raised when an operation attempts to add an existing graph edge."""


class GraphValidationError(GraphError):
    """Raised when a constructed PackageGraph violates an IR invariant."""


class ExecutionPlanError(GraphError):
    """Base exception for invalid immutable execution plans."""


class DuplicatePlanOperationError(ExecutionPlanError):
    """Raised when a plan builder receives the same semantic operation twice."""


class ReconstructionError(Exception):
    """Raised when an execution plan cannot be applied to an OOXML package."""
