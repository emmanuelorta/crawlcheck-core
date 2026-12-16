"""CrawlCheck: resolve a domain, decide an agent action, verify the evidence. https://crawlcheck.io/docs/api"""
from .client import CrawlCheck, CrawlCheckError, VERSION, ACTIONS, RECEIPT_HEADER, normalize_domain, receipt_header, tool_operation, check_decision, decision_scope, ACTION_MAX_LIFETIME_S, MAX_CLOCK_SKEW_S
from .verify import verify_document, canon, key_id, KEY_POLICY, key_policy_from, key_policy_check, apply_key_policy, pinned_key_policy, CRAWLCHECK_KEY_IDS
from .lock import lock_tool_hash, lock_from_tools, check_lock, LOCK_V1_MAX_TOOLS
from .jcs import jcs_v1, jcs_canon, jcs_contract, jcs_extras, JCS_V1_SPEC
from .tsd import tool_set_digest, tsd_canonical, tsd_contract_entry, ToolSetDigestError, TSD_SPEC
from .continuity import (continuity_check, continuity_failure, continuity_policy, acceptance_of, lock_parts, lock_tool_parts,
                         CONTINUITY_DEFAULT_POLICY, CONTINUITY_CHANGE_CLASSES, CONTINUITY_FAILURE_CLASSES,
                         GUARD_FAILURE_CLASSES, guard_failure_class_of,
                         verify_lock_baseline, sign_lock, new_operator_key, CRAWLCHECK_LOCK_KIDS)
from .staple import parse_staple, staple_check, staple_from_headers
from .mcp import McpPreflight, McpPreflightRefused, with_preflight
from .continuity_gate import ContinuityGate, ContinuityRefused
from .revocations import new_revocation_store, apply_revocations, revoked_for
from .tools import agent_tools, tools_for
from .log import new_log_store, log_observe, log_observe_answer, log_heads, log_gossip, log_check, log_prune, verify_witness_token, verify_witness_cosig, witness_message, WITNESS_KEY, observer_identity, WITNESS_TOKEN_ISSUER

__version__ = VERSION
__all__ = ["CrawlCheck", "CrawlCheckError", "verify_document", "canon", "key_id", "KEY_POLICY", "key_policy_from", "key_policy_check", "apply_key_policy", "pinned_key_policy", "CRAWLCHECK_KEY_IDS", "ACTIONS", "RECEIPT_HEADER", "normalize_domain", "receipt_header", "check_decision", "decision_scope", "continuity_check", "continuity_failure", "continuity_policy", "acceptance_of", "lock_parts", "lock_tool_parts", "CONTINUITY_DEFAULT_POLICY", "CONTINUITY_CHANGE_CLASSES", "CONTINUITY_FAILURE_CLASSES", "GUARD_FAILURE_CLASSES", "guard_failure_class_of", "verify_lock_baseline", "sign_lock", "new_operator_key", "CRAWLCHECK_LOCK_KIDS", "tool_operation", "ACTION_MAX_LIFETIME_S", "MAX_CLOCK_SKEW_S", "lock_tool_hash", "lock_from_tools", "check_lock", "LOCK_V1_MAX_TOOLS", "jcs_v1", "jcs_canon", "jcs_contract", "jcs_extras", "JCS_V1_SPEC", "tool_set_digest", "tsd_canonical", "tsd_contract_entry", "ToolSetDigestError", "TSD_SPEC", "new_log_store", "log_observe", "log_observe_answer", "log_heads", "log_gossip", "log_check", "log_prune", "verify_witness_token", "verify_witness_cosig", "witness_message", "WITNESS_KEY", "observer_identity", "WITNESS_TOKEN_ISSUER", "parse_staple", "staple_check", "staple_from_headers", "new_revocation_store", "apply_revocations", "revoked_for", "McpPreflight", "McpPreflightRefused", "ContinuityGate", "ContinuityRefused", "with_preflight", "agent_tools", "tools_for", "__version__"]

# Outside-witness verification of the answer log's checkpoint (C2SP), see checkpoint.py
from .checkpoint import (LOG_ORIGIN, LOG_VKEY, WITNESS_VKEYS, parse_vkey, parse_checkpoint, verify_checkpoint,  # noqa: E402
                         verify_inclusion, verify_consistency, verify_answer_in_log)
__all__ += ["LOG_ORIGIN", "LOG_VKEY", "WITNESS_VKEYS", "parse_vkey", "parse_checkpoint", "verify_checkpoint",
            "verify_inclusion", "verify_consistency", "verify_answer_in_log"]
