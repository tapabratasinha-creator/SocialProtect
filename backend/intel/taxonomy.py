"""
Structured Fraud & Scam Detection Taxonomy and Versioned Deterministic Rule Engine.
Supports English, Hindi (Devanagari), Bengali (Bangla), and Hinglish cues.
Every rule includes: rule_id, version, category_group, category, description,
severity, weight, false_positive_notes, and multilingual regex patterns.
"""

import re
from typing import Any, Dict, List

TAXONOMY_VERSION = "1.0.0"

TAXONOMY_GROUPS: List[Dict[str, Any]] = [
    {
        "id": "financial_investment",
        "code": "A",
        "name": "Financial & Investment Fraud",
        "subcategories": [
            "Investment scams",
            "Ponzi schemes",
            "Pyramid schemes",
            "Fake trading platforms",
            "Cryptocurrency scams",
            "Guaranteed-return fraud",
            "Advance-fee fraud",
            "Loan scams",
            "Fake refund schemes",
            "Recovery scams",
            "Fake financial advisers",
        ],
    },
    {
        "id": "employment_task",
        "code": "B",
        "name": "Employment & Task Fraud",
        "subcategories": [
            "Task-based earning scams",
            "Fake recruitment",
            "Registration-fee fraud",
            "Fake work-from-home jobs",
            "Fake internships",
            "Commission fraud",
            "Prepaid-task scams",
            "Fake salary or bonus claims",
        ],
    },
    {
        "id": "digital_communication",
        "code": "C",
        "name": "Digital Communication Fraud",
        "subcategories": [
            "Phishing",
            "Smishing",
            "Vishing",
            "Email spoofing",
            "Fake customer support",
            "Impersonation",
            "Social engineering",
            "OTP theft",
            "Credential harvesting",
            "Account takeover attempts",
        ],
    },
    {
        "id": "ecommerce_delivery",
        "code": "D",
        "name": "E-commerce & Delivery Fraud",
        "subcategories": [
            "Fake courier notifications",
            "Parcel customs scams",
            "Fake delivery charges",
            "Fake online stores",
            "Marketplace fraud",
            "Seller impersonation",
            "Payment-before-delivery fraud",
        ],
    },
    {
        "id": "identity_social",
        "code": "E",
        "name": "Identity & Social Media Fraud",
        "subcategories": [
            "Fake profiles",
            "Brand impersonation",
            "Government impersonation",
            "Fake celebrity accounts",
            "Romance scams",
            "Sextortion",
            "Fake giveaways",
            "Account recovery scams",
        ],
    },
    {
        "id": "device_technical",
        "code": "F",
        "name": "Device & Technical Threats",
        "subcategories": [
            "Malicious APK distribution",
            "Remote-access application scams",
            "Fake software updates",
            "Malware distribution links",
            "Malicious browser extensions",
            "Fake technical support",
            "Screen-sharing manipulation",
        ],
    },
    {
        "id": "emerging_india",
        "code": "G",
        "name": "Emerging & India-Specific Threats",
        "subcategories": [
            "Digital arrest scams",
            "UPI collect-request manipulation",
            "QR-code payment deception",
            "Loan-app abuse",
            "Government-benefit impersonation",
            "Fake legal notices",
            "AI-generated impersonation",
            "Deepfake / voice-cloning fraud indicators",
            "Fake investment advertisements",
            "Online gaming & payment fraud",
        ],
    },
]

DETECTION_RULES: List[Dict[str, Any]] = [
    {
        "rule_id": "SP-RULE-ADV-001",
        "version": "1.1",
        "group_id": "financial_investment",
        "category": "advance_fee",
        "title": "Advance-fee or refundable deposit demand",
        "description": "Requests an upfront registration, activation, security, or clearance deposit before releasing earnings, goods, or refunds.",
        "severity": "high",
        "weight": 18,
        "false_positive_notes": "Legitimate e-commerce deposits or government exam fees may mention registration fees; context matters.",
        "patterns": [
            r"security\s+deposit",
            r"registration\s+fee",
            r"activation\s+fee",
            r"processing\s+fee",
            r"clearance\s+fee",
            r"refundable.*(?:fee|deposit)",
            r"send.*money.*first",
            r"paise\s+(?:pehle|bhejo|jama)",
            r"पंजीकरण\s+शुल्क",
            r"जमानत\s+राशि",
            r"অগ্রিম\s+(?:টাকা|ফি)",
            r"রেজিস্ট্রেশন\s+ফি",
        ],
    },
    {
        "rule_id": "SP-RULE-TASK-002",
        "version": "1.1",
        "group_id": "employment_task",
        "category": "task_scam",
        "title": "Task-based earning offer",
        "description": "Promises daily income for low-skill online actions such as liking videos, rating apps, or completing prepaid tasks.",
        "severity": "high",
        "weight": 16,
        "false_positive_notes": "Valid freelance platforms rarely promise fixed daily payouts via messaging apps.",
        "patterns": [
            r"like.*(?:instagram|youtube|video|reel)",
            r"watch.*video.*earn",
            r"simple\s+task",
            r"prepaid\s+task",
            r"complete.*task.*earn",
            r"work\s+from\s+home.*daily",
            r"earn.*(?:per\s+day|daily)",
            r"ghar\s+baithe.*(?:kamai|earn|paisa)",
            r"घर\s+बैठे.*कमाई",
            r"ভিডিও\s+লাইক.*আয়",
            r"ঘরে\s+বসে\s+আয়",
        ],
    },
    {
        "rule_id": "SP-RULE-INV-003",
        "version": "1.1",
        "group_id": "financial_investment",
        "category": "investment",
        "title": "Guaranteed or unrealistic return claim",
        "description": "Promises guaranteed, risk-free, or doubled returns typical of Ponzi, trading, or crypto doubling schemes.",
        "severity": "high",
        "weight": 16,
        "false_positive_notes": "Regulated fixed-income instruments mention fixed interest rates; evaluate alongside entity identity.",
        "patterns": [
            r"guaranteed\s+(?:return|profit)",
            r"double\s+your\s+money",
            r"risk[- ]free\s+investment",
            r"fixed\s+return",
            r"100%\s+profit",
            r"crypto.*(?:profit|doubl|signal)",
            r"\b\d+x\s+return",
            r"paisa\s+double",
            r"गारंटीड\s+(?:रिटर्न|मुनाफा)",
            r"পাকা\s+লাভ",
            r"টাকা\s+দ্বিগুণ",
        ],
    },
    {
        "rule_id": "SP-RULE-CRED-004",
        "version": "1.3",
        "group_id": "digital_communication",
        "category": "credential_theft",
        "title": "OTP, PIN, password, or KYC credential request",
        "description": "Asks the recipient to disclose one-time passcodes, UPI/ATM PINs, passwords, CVVs, or complete urgent KYC links.",
        "severity": "critical",
        "weight": 24,
        "false_positive_notes": "Requires action/request context so educational articles warning against sharing OTPs are not flagged.",
        "patterns": [
            r"(?:send|share|enter|tell|provide|give|batao|bhejo|dao|pathao)\s+(?:your\s+|the\s+|me\s+)?(?:otp|one[\s-]?time[\s-]?password|cvv|mpin|upi[\s-]?pin|atm[\s-]?pin|password|passcode)",
            r"(?:otp|password|cvv|pin|credentials)\s+(?:is\s+)?(?:required|needed|request|to\s+verify|immediately|now)",
            r"urgent\s+(?:otp|password|pin|kyc)",
            r"login.*verify",
            r"verify.*account\s+(?:immediately|now|today|here|or|to\s+avoid)",
            r"kyc\s+(?:verification|update|expir)(?:.{0,30}(?:click|link|http|urgent|block|suspend|today))",
            r"enter.*card\s+(?:number|details|cvv)",
            r"(?:ओटीपी|पासवर्ड|पिन).{0,20}(?:भेजें|बताएं|डालें)",
            r"(?:পাসওয়ার্ড|ওটিপি|পিন).{0,20}(?:পাঠান|দিন|দিতে)",
        ],
    },
    {
        "rule_id": "SP-RULE-IMP-005",
        "version": "1.1",
        "group_id": "ecommerce_delivery",
        "category": "impersonation",
        "title": "Authority, courier, or bank impersonation cue",
        "description": "Claims to be customs, police, courier, bank, or government support threatening account freezes or parcel seizure.",
        "severity": "high",
        "weight": 14,
        "false_positive_notes": "Genuine courier notices include verifiable tracking IDs matching the official website.",
        "patterns": [
            r"official\s+support",
            r"customer\s+care",
            r"bank\s+representative",
            r"police\s+officer",
            r"government\s+officer",
            r"customs\s+(?:officer|department)",
            r"courier\s+department",
            r"parcel.*(?:hold|seiz|customs)",
            r"legal\s+action",
            r"account\s+will\s+be\s+(?:blocked|suspended|frozen)",
            r"will\s+be\s+suspended",
            r"कस्टम्स",
            r"গ্রেফতার",
        ],
    },
    {
        "rule_id": "SP-RULE-DARR-006",
        "version": "1.0",
        "group_id": "emerging_india",
        "category": "digital_arrest",
        "title": "Digital arrest or video-call interrogation threat",
        "description": "Coerces victims with fake arrest warrants, CBI/ED/NCB/TRAI claims, or demands to stay on a video call.",
        "severity": "critical",
        "weight": 26,
        "false_positive_notes": "Indian law enforcement does not conduct 'digital arrest' or demand bail via UPI.",
        "patterns": [
            r"digital\s+arrest",
            r"stay\s+on\s+(?:video\s+)?call",
            r"skype.*(?:police|cbi|interrogat)",
            r"(?:cbi|ed|ncb|trai|cyber\s+cell).*(?:case|warrant|block|arrest)",
            r"money\s+laundering.*account",
            r"डिजिटल\s+अरेस्ट",
            r"ডিজিটাল\s+অ্যারেস্ট",
        ],
    },
    {
        "rule_id": "SP-RULE-RACC-007",
        "version": "1.0",
        "group_id": "device_technical",
        "category": "remote_access_apk",
        "title": "Remote-access app or suspicious APK instruction",
        "description": "Directs users to install screen-sharing tools or sideloaded APK files for support, refunds, or KYC.",
        "severity": "critical",
        "weight": 24,
        "false_positive_notes": "Corporate IT teams may use remote tools on managed work devices; unsolicited personal requests are high risk.",
        "patterns": [
            r"\b(?:anydesk|teamviewer|quicksupport|rustdesk|airdroid)\b",
            r"screen\s*shar(?:e|ing)",
            r"install.*\.apk\b",
            r"download.*apk",
            r"allow\s+unknown\s+sources",
            r"enable\s+accessibility",
        ],
    },
    {
        "rule_id": "SP-RULE-UPI-008",
        "version": "1.0",
        "group_id": "emerging_india",
        "category": "upi_deception",
        "title": "UPI collect-request or QR-code deception",
        "description": "Claims a user must scan a QR code or enter a UPI PIN in order to receive money, a refund, or a prize.",
        "severity": "critical",
        "weight": 22,
        "false_positive_notes": "You never need to enter a UPI PIN or scan a QR code to receive money.",
        "patterns": [
            r"scan.*qr.*(?:receive|get|refund|credit)",
            r"enter.*(?:upi\s*)?pin.*(?:receive|get|refund)",
            r"approve.*collect\s+request.*receive",
            r"qr\s+code\s+scan\s+karke.*(?:paise\s+lo|receive)",
            r"पिन\s+डालें.*(?:प्राप्त|मिलेंगे)",
            r"কিউআর.*স্ক্যান.*টাকা\s+পাবেন",
        ],
    },
    {
        "rule_id": "SP-RULE-URG-009",
        "version": "1.0",
        "group_id": "digital_communication",
        "category": "urgency",
        "title": "Urgency or scarcity pressure",
        "description": "Uses artificial deadlines or limited-slot claims to discourage independent verification.",
        "severity": "medium",
        "weight": 8,
        "false_positive_notes": "Promotions and legitimate deadline reminders also use urgency words; never treat alone as fraud.",
        "patterns": [
            r"only\s+\d+\s+slots",
            r"limited\s+time",
            r"act\s+now",
            r"\burgent\b",
            r"expires\s+today",
            r"\bhurry\b",
            r"last\s+chance",
            r"immediately",
            r"within\s+\d+\s+hours",
            r"jaldi\s+karo",
            r"तुरंत",
            r"অবিলম্বে",
            r"এখনই",
        ],
    },
    {
        "rule_id": "SP-RULE-REW-010",
        "version": "1.0",
        "group_id": "identity_social",
        "category": "reward_prize",
        "title": "Unsolicited lottery, giveaway, or cash prize claim",
        "description": "Notifies the recipient of an unexpected lottery win, bonus, or giveaway requiring claim action.",
        "severity": "medium",
        "weight": 10,
        "false_positive_notes": "Legitimate contests entered explicitly should still be checked through the brand's official channel.",
        "patterns": [
            r"you\s+have\s+won",
            r"congratulations.*winner",
            r"claim.*reward",
            r"free\s+prize",
            r"cash\s+prize",
            r"\blottery\b",
            r"kbc\s+winner",
        ],
    },
    {
        "rule_id": "SP-RULE-LOAN-011",
        "version": "1.0",
        "group_id": "emerging_india",
        "category": "loan_app_abuse",
        "title": "Instant loan / harassment cue",
        "description": "Advertises instant no-document loans or threatens contact-list exposure/blackmail over repayment.",
        "severity": "high",
        "weight": 14,
        "false_positive_notes": "Licensed NBFCs/banks disclose clear terms and never threaten contact-list shaming.",
        "patterns": [
            r"instant\s+loan.*no\s+(?:doc|cibil|verification)",
            r"pre[- ]approved\s+loan.*fee",
            r"send\s+(?:your\s+)?photos?\s+to\s+contacts",
            r"leak.*contacts",
        ],
    },
]

_COMPILED_RULES = [
    {**rule, "_compiled": [re.compile(p, re.IGNORECASE) for p in rule["patterns"]]}
    for rule in DETECTION_RULES
]


def evaluate_rules(text: str) -> Dict[str, Any]:
    """
    Runs all versioned multilingual rules against normalized text.
    Returns structured rule hits, categories, readable signals, and weight sum.
    """
    if not text:
        return {"version": TAXONOMY_VERSION, "categories": [], "signals": [], "rule_hits": [], "rule_weight": 0}

    hits: List[Dict[str, Any]] = []
    categories = set()
    signals: List[str] = []
    total_weight = 0

    for rule in _COMPILED_RULES:
        matched_excerpt = None
        for cre in rule["_compiled"]:
            m = cre.search(text)
            if m:
                matched_excerpt = m.group(0)[:80]
                break
        if matched_excerpt:
            categories.add(rule["category"])
            signals.append(f"{rule['title']} ({rule['rule_id']})")
            total_weight += int(rule["weight"])
            hits.append({
                "rule_id": rule["rule_id"],
                "version": rule["version"],
                "group_id": rule["group_id"],
                "category": rule["category"],
                "title": rule["title"],
                "severity": rule["severity"],
                "weight": rule["weight"],
                "matched_phrase": matched_excerpt,
                "false_positive_notes": rule["false_positive_notes"],
            })

    return {
        "version": TAXONOMY_VERSION,
        "categories": sorted(categories),
        "signals": signals,
        "rule_hits": hits,
        "rule_weight": total_weight,
    }


def export_taxonomy_metadata() -> Dict[str, Any]:
    """Public metadata for /api/v1/intel/taxonomy (omits internal compiled regex objects)."""
    return {
        "version": TAXONOMY_VERSION,
        "groups": TAXONOMY_GROUPS,
        "rules": [
            {
                "rule_id": r["rule_id"],
                "version": r["version"],
                "group_id": r["group_id"],
                "category": r["category"],
                "title": r["title"],
                "description": r["description"],
                "severity": r["severity"],
                "weight": r["weight"],
                "false_positive_notes": r["false_positive_notes"],
                "pattern_count": len(r["patterns"]),
            }
            for r in DETECTION_RULES
        ],
    }
