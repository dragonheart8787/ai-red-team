"""The reasons of a decision, as the sentences the page shows (D69-UI-2, plan item 227).

OPA's ``deny_reasons`` and ``approval_reasons`` (``control_plane/policy/rego/authz.rego``) are
codes. The page shows each as one fixed sentence, written here and nowhere else; a code with no
sentence is
shown as its own string (``explain`` gives it ``text: None``). The table names every reason the Rego
file can produce (a test reads the file and compares), so a reason added there without a sentence
here, and without a place in ``RAW_REASONS``, turns a test red.

The sentences say what the reason means, as the Rego rule reads, and decide nothing: the decision is
OPA's and is shown beside them.
"""

from __future__ import annotations

from collections.abc import Iterable

REASON_TEXT: dict[str, str] = {
    # deny_reasons
    "target_out_of_scope": "目標不在已登記的授權範圍內。",
    "forbidden_data": "提議涉及政策禁止的資料類別。",
    "forbidden_data_observed": "證據中觀察到政策禁止的資料類別。",
    "target_in_deny_scope": "目標落在政策明確拒絕的範圍內。",
    "action_denied_by_policy": "政策明確拒絕這個動作。",
    "action_not_in_policy": "政策沒有提到這個動作，預設拒絕。",
    "authorization_not_resolved": "授權解析器沒有確認這個目標與動作在授權範圍內。",
    "policy_document_invalid": "適用的政策文件有一份格式不合格，所有動作一律拒絕。",
    "target_not_in_allow_scope": "目標不在每一份政策允許的範圍內。",
    "over_rate_limit": "已超過政策設定的請求速率上限。",
    "target_count_exceeds_budget": "目標數量超過能力預算允許的上限。",
    "capability_budget_missing": "提議沒有寫明目標數量的預算。",
    "target_count_unknown": "無法得知這個目標涵蓋多少位址。",
    "budget_duration_exceeds_ceiling": "要求的執行時間超過全域上限。",
    "budget_duration_invalid": "要求的執行時間不是有效的正數。",
    "budget_duration_missing": "提議沒有寫明執行時間的預算。",
    "classification_conflict": "兩個具權威的資料分類互相矛盾。",
    # approval_reasons
    "untrusted_discovery_source": (
        "這個目標是由不受信任的工具輸出帶出來的，不是授權範圍內原本就列出的目標，需要人工確認。"),
    "high_risk": "風險被評為高，需要人工批准。",
    "unknown_classification_for_action_class": (
        "這類動作需要已知的資料分類，但目前未知，需要人工批准。"),
    "sensitive_data_hint": "Reviewer 提示可能涉及敏感資料，需要人工批准。",
    "non_authoritative_sensitivity": (
        "較低層級的紀錄標出了客戶未宣告的資料類別，需要人工批准。"),
    "proposal_without_task": "這個提議沒有對應的任務，需要人工批准。",
    "proposal_outside_task": "這個提議超出它所屬任務的範圍，需要人工批准。",
    "plan_implausible": "計畫檢查認為這個提議與任務目標不合理，需要人工批准。",
    "plan_unverified": "計畫檢查的資訊不足，無法確認這個提議合理，需要人工批准。",
    "plan_check_failed": "計畫檢查本身沒有成功完成，需要人工批准。",
}

#: Reasons shown as their own string. None today: every reason of the Rego file has a sentence.
RAW_REASONS: tuple[str, ...] = ()


def explain(codes: Iterable[str]) -> list[dict[str, str | None]]:
    """Each code with its sentence, or ``None`` for a code the table does not know."""
    return [{"code": code, "text": REASON_TEXT.get(code)} for code in codes]
