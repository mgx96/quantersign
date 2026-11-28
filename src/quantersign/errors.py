"""Every way the executor can say no. Each refusal carries a reason code."""

from enum import Enum


class Reason(str, Enum):
    MALFORMED = "malformed"                    # not a valid signed intent at all
    UNKNOWN_KEY = "unknown_key"                # signed by a key we do not trust
    ALGORITHM_MISMATCH = "algorithm_mismatch"  # envelope claims a different algorithm than the trusted key
    BAD_SIGNATURE = "bad_signature"            # signature does not match the exact bytes
    WRONG_AUDIENCE = "wrong_audience"          # meant for a different executor
    NOT_YET_VALID = "not_yet_valid"            # issued in the future
    EXPIRED = "expired"                        # past its expiry time
    LIFETIME_TOO_LONG = "lifetime_too_long"    # valid for longer than this executor allows
    UNKNOWN_ACTION = "unknown_action"          # this executor has no such action
    ACTION_NOT_ALLOWED = "action_not_allowed"  # the key may not authorize this action
    BAD_PARAMS = "bad_params"                  # parameters do not fit the action
    REPLAYED = "replayed"                      # this nonce was already used
    BAD_MANDATE = "bad_mandate"                # mandate is malformed or its signature is wrong
    MANDATE_EXPIRED = "mandate_expired"        # mandate is past its end date, or not yet valid
    MANDATE_TOO_LONG = "mandate_too_long"      # mandate runs longer than this executor allows
    MANDATE_REVOKED = "mandate_revoked"        # the user withdrew this mandate
    OUTSIDE_MANDATE = "outside_mandate"        # the action does not fit the mandate's rules
    BUDGET_EXCEEDED = "budget_exceeded"        # the mandate's daily budget would be exceeded
    DELEGATE_MISMATCH = "delegate_mismatch"    # signed by an agent the mandate does not name
    BAD_COUNTERSIGNATURE = "bad_countersignature"  # a hop's countersignature does not check out


class Refused(Exception):
    """Raised when an executor refuses to run an action."""

    def __init__(self, reason: Reason, detail: str = ""):
        self.reason = reason
        self.detail = detail
        super().__init__(f"{reason.value}: {detail}" if detail else reason.value)
