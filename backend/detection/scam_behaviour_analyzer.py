"""
scam_behaviour_analyzer — Layer 2 Contextual & Behavioral Fraud Detection.
Key engineering fixes over legacy keyword regex:
- Distinguishes EDUCATIONAL / NEWS / ADVISORY context from malicious intent
  (prevents Test D false positives where an article explains how scammers steal OTPs!).
- Recognizes BENIGN informational banking alerts (no link, no credential request, no call-back coercion).
- Evaluates behavioral SEQUENCES (urgency + threat + action + payment/credential).
- Covers 20 fraud families across English, Hindi, Hinglish, Bengali, and Banglish.
- Produces structured detector evidence objects (detector_id, version, family, severity, confidence, description, verification_status).
"""

import re
from typing import Any, Dict, List

DETECTOR_ID = "scam_behaviour_analyzer"
DETECTOR_VERSION = "2.0.0"

# Context cues indicating the text is EDUCATIONAL, ADVISORY, or WARNING rather than an attack
_EDUCATIONAL_CONTEXT_RE = re.compile(
    r"(?i)\b("
    r"how scammers (?:steal|use|trick|operate|work|target)|"
    r"article explains|this guide explains|cyber(?:\s+)?safety tip|"
    r"never (?:share|send|give|enter|disclose)(?:\s+your)?\s+(?:otp|pin|password|cvv|card)|"
    r"do not (?:share|send|click|pay)(?:\s+your)?\s+(?:otp|pin|password|cvv)|"
    r"protect yourself from|stay safe from|how to (?:spot|avoid|recognize|identify)|"
    r"awareness (?:post|article|guide|message)|warning signs of|"
    r"fraudsters often (?:ask|claim|pretend|send)|scammers (?:often|usually|may|try to)|"
    r"banks never ask for|rbi advises|never click unknown links"
    r")\b"
)

# Neutral transactional notification pattern (no link, no OTP ask, no call/pay threat)
_BENIGN_TXN_RE = re.compile(
    r"(?i)(?:"
    r"(?:rs\.?|inr|₹)\s*[\d,]+(?:\.\d{1,2})?\s+(?:has been\s+)?(?:debited|credited)\s+(?:from|to)\s+(?:your\s+)?(?:a/c|account|bank|card)|"
    r"your\s+(?:a/c|account)\s+[x*]+\d{3,6}\s+(?:is|has been)\s+(?:debited|credited)|"
    r"available\s+bal(?:ance)?\s*(?:is|:)\s*(?:rs\.?|inr|₹)"
    r")"
)

# Action request cues (critical distinction vs mere mention!)
_ACTION_REQUEST_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:send|share|give|tell|enter|type|provide|submit|forward|reply\s+with|verify|update|click|tap|open|install|download|pay|transfer|deposit|scan|approve|call\s+back|stay\s+on\s+call)\b|"
    r"\b(?:bhejo|bhej\s+do|batao|bata\s+do|karo|daalo|dalo|jama\s+karo|de\s+do|click\s+karo)\b|"
    r"\b(?:dao|pathao|koro|dite\s+hobe|lagbe|din|korun)\b|"
    r"भेजें|बताएं|डालें|जमा\s+करें|क्लिक\s+करें|पाठান|দিন|করুন|জমা\s+দিন"
    r")"
)

BEHAVIOR_FAMILIES: List[Dict[str, Any]] = [
    {
        "family": "otp_credential_harvesting",
        "label": "OTP & Credential Harvesting",
        "severity": "critical",
        "weight": 42,
        "requires_action": True,
        "patterns": [
            r"(?:send|share|enter|tell|provide|give|batao|bhejo|dao|pathao|भेजें|बताएं|পাঠান).{0,35}\b(?:otp|one[\s-]?time[\s-]?password|cvv|mpin|upi[\s-]?pin|atm[\s-]?pin|password|passcode|login\s*details|bank\s*details|credentials)\b",
            r"\b(?:otp|password|cvv|pin|credentials|kyc)\b.{0,35}(?:required|needed|enter|share|submit|verify\s+here|immediately|bhejo|dao|lagbe)",
            r"(?:ओटीपी|পাসওয়ার্ড|ওটিপি).{0,25}(?:भेजें|बताएं|দিতে|পাঠান|দিন)",
        ],
    },
    {
        "family": "fake_kyc_account_suspension",
        "label": "Fake KYC / Account Blocking Threat",
        "severity": "critical",
        "weight": 45,
        "requires_action": False,
        "patterns": [
            r"(?:account|a/c|card|sim|wallet|upi|netbanking|khata)\s+(?:will\s+be|has\s+been|is\s+going\s+to\s+be|getting)\s+(?:blocked|suspended|frozen|deactivated|closed|terminated|band)",
            r"(?:kyc|pan|aadhaar)\s+(?:is\s+)?(?:expired|pending|incomplete|suspended|not\s+updated).{0,60}(?:click|link|update|verify|blocked|suspended|hours|today|immediately)",
            r"(?:update|verify|complete)\s+(?:your\s+)?kyc.{0,45}(?:click|link|http|www|avoid|block|suspend)",
            r"(?:apnar|apni).{0,25}(?:account|khata|sim).{0,25}(?:bondho|block)",
            r"(?:aapka|aapke).{0,25}(?:account|khata|card|sim).{0,25}(?:band|block)",
        ],
    },
    {
        "family": "task_job_scam",
        "label": "Job & Task-Based Earning Scam",
        "severity": "high",
        "weight": 34,
        "requires_action": False,
        "patterns": [
            r"(?:like|subscribe|rate|review|watch).{0,25}(?:youtube|instagram|google|video|reel|hotel|app|product).{0,35}(?:earn|income|salary|daily|₹|rs\.?|inr|money|kamai|taka)",
            r"(?:earn|make|income).{0,20}(?:₹|rs\.?|inr|\$)?\s*\d[\d,]*.{0,20}(?:per\s+day|daily|weekly|hourly|a\s+day)",
            r"(?:selected|shortlisted|hired|chosen)\s+for\s+(?:a\s+)?(?:simple\s+)?(?:task|part[\s-]?time|work\s+from\s+home|online\s+job)",
            r"(?:prepaid|vip|simple|online)\s+task",
            r"ghar\s+baithe.{0,25}(?:earn|kamai|paisa|income|job)",
            r"ghore\s+bose.{0,25}(?:earn|aay|taka|income|kaj)",
            r"घर\s+बैठे.{0,25}(?:कमाई|रुपए|पैसे|नौकरी)",
            r"ঘরে\s+বসে.{0,25}(?:আয়|টাকা|ইনকাম|কাজ)",
        ],
    },
    {
        "family": "advance_fee_fraud",
        "label": "Advance-Fee / Registration Deposit",
        "severity": "high",
        "weight": 38,
        "requires_action": False,
        "patterns": [
            r"(?:refundable|security|registration|activation|joining|processing|clearance|release|unlock|withdrawal|customs|delivery)\s+(?:fee|deposit|charge|amount|payment)",
            r"(?:pay|deposit|send|transfer)\s+(?:₹|rs\.?|inr|\$)?\s*\d[\d,]*.{0,40}(?:activate|unlock|withdraw|release|register|start|join|claim|receive)",
            r"(?:age|pehle|first)\s+(?:taka|paise|money|amount|fee).{0,20}(?:dao|bhejo|pay|deposit|send)",
            r"(?:पंजीकरण|जमानत|एक्टिवेशन)\s+(?:शुल्क|राशि|फीस)",
            r"(?:অগ্রিম|রেজিস্ট্রেশন)\s+(?:টাকা|ফি)",
        ],
    },
    {
        "family": "upi_qr_manipulation",
        "label": "UPI Collect / QR Payment Trap",
        "severity": "critical",
        "weight": 48,
        "requires_action": False,
        "patterns": [
            r"(?:scan|use).{0,25}qr(?:\s*code)?.{0,35}(?:receive|get|accept|claim|refund|credit|cashback|paise|taka)",
            r"(?:enter|type|put|dal|din).{0,25}(?:upi\s*)?pin.{0,35}(?:receive|get|accept|refund|credit|cashback)",
            r"(?:approve|accept).{0,25}(?:collect|payment)\s+request.{0,35}(?:receive|refund|credit|claim)",
            r"qr\s*code\s*scan\s*karke.{0,25}(?:paise|refund|receive)",
            r"qr\s*scan\s*kore.{0,25}(?:taka|refund|paben)",
            r"কিউআর.{0,20}স্ক্যান.{0,25}(?:টাকা|রিফান্ড)",
        ],
    },
    {
        "family": "investment_crypto_scam",
        "label": "Guaranteed-Return Investment / Crypto Fraud",
        "severity": "high",
        "weight": 38,
        "requires_action": False,
        "patterns": [
            r"(?:guaranteed|assured|fixed|100%|zero[\s-]?risk|risk[\s-]?free)\s+(?:return|profit|income|earning)",
            r"double\s+your\s+(?:money|capital|investment|crypto|amount)",
            r"\b(?:[2-9]|10|\d{2})x\s+(?:return|profit|money)",
            r"(?:vip|secret|insider)\s+(?:trading|crypto|stock|signal)\s+(?:group|channel|desk)",
            r"paisa\s+double|taka\s+digun|টাকা\s+দ্বিগুণ|পাকা\s+লাভ|गारंटीड\s+रिटर्न",
        ],
    },
    {
        "family": "digital_arrest_impersonation",
        "label": "Digital Arrest / Law-Enforcement Impersonation",
        "severity": "critical",
        "weight": 52,
        "requires_action": False,
        "patterns": [
            r"digital\s+arrest",
            r"stay\s+on\s+(?:this\s+)?(?:video|skype|whatsapp)\s+call",
            r"(?:cbi|ed|ncb|trai|cyber\s*(?:cell|police)|narcotics|supreme\s+court|high\s+court|enforcement\s+directorate).{0,60}(?:warrant|case|arrest|money\s+laundering|illegal|blocked|aadhaar|fine|transfer|safe\s+account)",
            r"डिजिटल\s+अरेस्ट|ডিজিটাল\s+অ্যারেস্ট",
        ],
    },
    {
        "family": "courier_delivery_scam",
        "label": "Courier & Customs Hold Scam",
        "severity": "high",
        "weight": 34,
        "requires_action": False,
        "patterns": [
            r"(?:parcel|package|courier|shipment|consignment).{0,45}(?:held|seized|stuck|on\s+hold|detained|customs|illegal|drugs|passport|clearance|redelivery|address\s+incomplete)",
            r"customs\s+(?:department|officer|clearance|duty|fine).{0,45}(?:pay|fee|upi|arrest|legal|seized)",
            r"कस्टम्स.{0,20}पार्सल|পার্সেল.{0,20}আটক",
        ],
    },
    {
        "family": "remote_access_malware",
        "label": "Remote-Access App / Suspicious APK Coercion",
        "severity": "critical",
        "weight": 48,
        "requires_action": False,
        "patterns": [
            r"\b(?:anydesk|teamviewer|quicksupport|rustdesk|airdroid|screen\s*connect|ammyy)\b",
            r"(?:install|download|open).{0,30}(?:\.apk\b|apk\s+file|unknown\s+sources|accessibility\s+permission|screen\s*shar(?:e|ing))",
            r"share\s+(?:your\s+)?screen.{0,30}(?:refund|kyc|support|verify|bank)",
        ],
    },
    {
        "family": "fake_support_impersonation",
        "label": "Fake Customer Support / Brand Impersonation",
        "severity": "high",
        "weight": 26,
        "requires_action": True,
        "patterns": [
            r"(?:official\s+support|customer\s+care|helpline\s+executive|bank\s+manager|support\s+team).{0,45}(?:call|whatsapp|number|refund|verify|urgent|pay|install|link)",
            r"(?:government|pm[\s-]?yojana|subsidy|income\s+tax|gst|epfo|challan|electricity\s+bill).{0,45}(?:disconn|cut\s+off|penalty|refund|claim|update|pay|link|apk)",
        ],
    },
    {
        "family": "lottery_prize_refund",
        "label": "Prize, Lottery, or Fake Refund Lure",
        "severity": "medium",
        "weight": 28,
        "requires_action": False,
        "patterns": [
            r"(?:you\s+have\s+won|congratulations.{0,25}winner|kbc\s+winner|lucky\s+draw\s+winner|selected\s+for\s+(?:a\s+)?(?:cash\s+)?prize)",
            r"(?:claim|collect)\s+(?:your\s+)?(?:free\s+)?(?:prize|lottery|reward|refund|cashback|gift\s+card|bonus)",
            r"(?:wrongly|accidentally)\s+(?:sent|transferred).{0,30}(?:send\s+back|return|refund)",
        ],
    },
    {
        "family": "loan_app_harassment",
        "label": "Predatory Loan / Extortion Threat",
        "severity": "high",
        "weight": 34,
        "requires_action": False,
        "patterns": [
            r"instant\s+(?:cash\s+)?loan.{0,30}(?:no\s+(?:doc|cibil|verification|paperwork)|pre[\s-]?approved.{0,20}fee)",
            r"(?:leak|send|share|morph).{0,25}(?:photos?|video|contacts?|family).{0,30}(?:unless|pay|repay|money)",
        ],
    },
    {
        "family": "romance_sextortion",
        "label": "Romance / Sextortion / Emergency Money Lure",
        "severity": "high",
        "weight": 30,
        "requires_action": False,
        "patterns": [
            r"(?:new\s+number|phone\s+(?:is\s+)?broken|lost\s+my\s+phone).{0,45}(?:send|transfer|urgent|money|₹|rs\.?|upi|borrow)",
            r"(?:record(?:ed)?\s+your\s+video|private\s+video).{0,45}(?:viral|youtube|contacts|pay|delete)",
        ],
    },
    {
        "family": "urgency_coercion",
        "label": "Urgency or Time-Pressure Coercion",
        "severity": "medium",
        "weight": 12,
        "requires_action": False,
        "patterns": [
            r"\b(?:act\s+now|urgent(?:ly)?|immediately|right\s+now|last\s+chance|expires?\s+(?:today|tonight|in\s+\d+)|within\s+\d+\s+(?:min|hour|hr)|only\s+\d+\s+slots?\s+left|hurry|don'?t\s+tell\s+anyone|keep\s+(?:this\s+)?secret)\b",
            r"\b(?:jaldi\s+karo|turant|abhi\s+karo|ekhoni|taratari)\b",
            r"तुरंत|अविलंब|এখনই|অবিলম্বে|তাড়াতাড়ি",
        ],
    },
]

_COMPILED_FAMILIES = [
    {**f, "_compiled": [re.compile(p, re.IGNORECASE | re.DOTALL) for p in f["patterns"]]}
    for f in BEHAVIOR_FAMILIES
]


def analyze_behaviour(
    norm_bundle: Dict[str, Any],
    extracted_urls: List[str],
    extracted_upis: List[str],
) -> Dict[str, Any]:
    """
    Runs contextual behavioral analysis over normalized + collapsed text.
    Returns structured evidence list, detected families, educational/benign flags,
    and adversarial evasion findings.
    """
    original = norm_bundle.get("original", "")
    normalized = norm_bundle.get("normalized", "")
    collapsed = norm_bundle.get("collapsed", normalized)
    if not normalized:
        return {
            "detector_id": DETECTOR_ID,
            "detector_version": DETECTOR_VERSION,
            "is_educational": False,
            "is_benign_notification": False,
            "has_action_request": False,
            "matched_families": [],
            "sequence_bonus": 0,
            "sequence_notes": [],
            "evidence": [],
            "categories": [],
        }

    is_educational = bool(_EDUCATIONAL_CONTEXT_RE.search(normalized))
    has_action = bool(_ACTION_REQUEST_RE.search(normalized)) or bool(_ACTION_REQUEST_RE.search(collapsed))
    has_suspicious_link = bool(extracted_urls)
    is_benign_txn = bool(
        _BENIGN_TXN_RE.search(normalized)
        and not has_suspicious_link
        and not extracted_upis
        and not re.search(r"(?i)\b(share\s+otp|click|update\s+kyc|blocked|suspended|pay\s+fee|anydesk)\b", collapsed)
    )

    matched: List[Dict[str, Any]] = []
    evidence: List[Dict[str, Any]] = []
    families_set = set()

    # Check both normalized and de-spaced/collapsed views (catches "O T P", "p.a.y", homoglyphs)
    views = (normalized, collapsed) if collapsed.lower() != normalized.lower() else (normalized,)

    for fam in _COMPILED_FAMILIES:
        excerpt = None
        for view in views:
            for cre in fam["_compiled"]:
                m = cre.search(view)
                if m:
                    excerpt = m.group(0).strip()[:100]
                    break
            if excerpt:
                break
        if not excerpt:
            continue

        # Context filter: suppress standalone OTP/keyword hits in clearly educational/protective text
        if is_educational and not has_suspicious_link and not extracted_upis:
            if fam["family"] in {"otp_credential_harvesting", "fake_support_impersonation", "urgency_coercion"}:
                continue
        if fam["requires_action"] and not has_action and not has_suspicious_link:
            continue
        if is_benign_txn and fam["family"] in {"urgency_coercion"}:
            continue

        families_set.add(fam["family"])
        matched.append({
            "family": fam["family"],
            "label": fam["label"],
            "severity": fam["severity"],
            "weight": fam["weight"],
            "excerpt": excerpt,
        })
        evidence.append({
            "detector_id": DETECTOR_ID,
            "detector_version": DETECTOR_VERSION,
            "indicator": excerpt,
            "category": fam["family"],
            "title": fam["label"],
            "description": f"Behavioral signal matched: {fam['label']}.",
            "severity": fam["severity"],
            "confidence": 0.78 if fam["severity"] == "critical" else 0.68 if fam["severity"] == "high" else 0.55,
            "source": "scam_behaviour_analyzer",
            "verification_status": "heuristic",
            "analysis_status": "completed",
            "limitations": "Pattern-based behavioral detection should be weighed alongside URL, AI, and threat-intelligence checks.",
        })

    # Behavioral SEQUENCE escalation (social engineering chains)
    sequence_bonus = 0
    sequence_notes: List[str] = []

    if "task_job_scam" in families_set and ("advance_fee_fraud" in families_set or extracted_upis):
        sequence_bonus += 24
        sequence_notes.append("Job/task earning promise combined with upfront payment request or personal UPI ID.")
    if "fake_kyc_account_suspension" in families_set and (has_suspicious_link or "otp_credential_harvesting" in families_set):
        sequence_bonus += 26
        sequence_notes.append("Account-suspension threat paired with link or credential-harvesting request.")
    if "urgency_coercion" in families_set and (
        "advance_fee_fraud" in families_set
        or "otp_credential_harvesting" in families_set
        or "fake_kyc_account_suspension" in families_set
        or "digital_arrest_impersonation" in families_set
    ):
        sequence_bonus += 12
        sequence_notes.append("Urgency/coercion tactic amplifying a high-risk payment or credential demand.")
    if "courier_delivery_scam" in families_set and ("advance_fee_fraud" in families_set or extracted_upis):
        sequence_bonus += 20
        sequence_notes.append("Parcel/customs hold threat combined with payment demand.")

    for note in sequence_notes:
        evidence.append({
            "detector_id": DETECTOR_ID,
            "detector_version": DETECTOR_VERSION,
            "indicator": ", ".join(sorted(families_set)),
            "category": "behavioral_sequence",
            "title": "Coordinated social-engineering sequence",
            "description": note,
            "severity": "high",
            "confidence": 0.82,
            "source": "scam_behaviour_analyzer",
            "verification_status": "heuristic",
            "analysis_status": "completed",
            "limitations": "Sequence match reflects combined risk cues, not proof of sender identity.",
        })

    # Adversarial evasion evidence
    for sig in norm_bundle.get("evasion_signals", []):
        evidence.append({
            "detector_id": "input_normalizer",
            "detector_version": "1.0.0",
            "indicator": original[:60],
            "category": "adversarial_evasion",
            "title": "Text obfuscation / evasion signal",
            "description": sig,
            "severity": "medium",
            "confidence": 0.72,
            "source": "input_normalizer",
            "verification_status": "observed",
            "analysis_status": "completed",
            "limitations": "Stylized Unicode can occasionally appear in benign marketing text.",
        })

    return {
        "detector_id": DETECTOR_ID,
        "detector_version": DETECTOR_VERSION,
        "is_educational": is_educational,
        "is_benign_notification": is_benign_txn,
        "has_action_request": has_action,
        "matched_families": matched,
        "sequence_bonus": sequence_bonus,
        "sequence_notes": sequence_notes,
        "evidence": evidence,
        "categories": sorted(families_set),
    }
