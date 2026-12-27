"""Errors raised by policy checks and sandbox execution."""


class SandboxKitError(Exception):
    """Base error for sandboxkit."""


class PolicyError(SandboxKitError):
    """The policy file is missing or invalid."""


class PolicyDenied(SandboxKitError):
    """An action was blocked by policy."""


class SandboxError(SandboxKitError):
    """The sandbox backend failed to run an action."""


class AgentError(SandboxKitError):
    """The agent could not produce a valid next step."""
