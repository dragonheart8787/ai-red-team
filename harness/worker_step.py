"""D69 H5a2 (a8): what to do with the answer of one Worker call, as a pure decision.

The Worker is called once per claimed task and never asked again (plan items 47 and 60). Its answer
is one of five things, and the first four end the task without a proposal:

* a refusal or no proposal at all -> ``not_run``. This is the model's failure, not the allowlist's,
  so the refusal counter is not touched;
* a proposal whose action is outside the allowlist -> ``not_run``, and the refusal is counted
  (:func:`harness.action_allowlist.check_proposal_action`, with the counter given here);
* a proposal of an optional action the run turned on, for a target type that action is not offered
  for -> ``not_run``, counted the same way (D69-TOOLS T1, plan item 269: ``check_target_type``);
* a web.get proposal for a port the run did not register or a path that is not accepted ->
  ``not_run``, counted the same way (T2, plan item 274: ``check_web_request``), and so is an
  http.fingerprint proposal, or one with no evidence to read (T3, plan item 279:
  ``check_source_evidence``);
* a proposal whose action is on the list -> ``propose``: the loop goes on to the pause check, the
  cap check and the proposal.

Nothing is called here: no port, no model. The only effect is the count of a refused action.
"""

from __future__ import annotations

from harness.action_allowlist import (
    SIDE_PROPOSAL,
    RefusalCounter,
    check_proposal_action,
    check_source_evidence,
    check_target_type,
    check_web_request,
)
from harness.ports import WorkResult

STEP_PROPOSE = "propose"
STEP_NOT_RUN = "not_run"


def decide_after_work(result: WorkResult, refusals: RefusalCounter) -> str:
    """``propose`` or ``not_run``, for one Worker answer."""
    if result.refusal or result.proposal is None:
        return STEP_NOT_RUN
    refusals.about(result.action, getattr(result.proposal, "target", None))     # plan item 287
    if not check_proposal_action(result.action, counter=refusals).allowed:
        return STEP_NOT_RUN
    if not check_target_type(result.action, getattr(result.proposal, "target", None),
                             side=SIDE_PROPOSAL, counter=refusals).allowed:
        return STEP_NOT_RUN
    if not check_web_request(result.action, getattr(result.proposal, "target", None),
                             counter=refusals).allowed:
        return STEP_NOT_RUN
    if not check_source_evidence(result.action, getattr(result.proposal, "target", None),
                                 counter=refusals).allowed:
        return STEP_NOT_RUN
    return STEP_PROPOSE
