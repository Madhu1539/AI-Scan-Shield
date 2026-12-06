from app.schemas.analysis import Recommendation
from app.schemas.common import RiskLevel, ScamCategory, ScanType

VERDICT_NOTES: dict[str, dict[str, str]] = {
    "en": {
        "url": (
            "No major indicators were found in the checks performed. "
            "This website has not been verified as genuine, and its page content was not inspected."
        ),
        "text": (
            "No major indicators were found in this message. "
            "This does not verify the sender or that the message is genuine."
        ),
        "next_step": (
            "If this involves money, logins, or personal data, verify through the official app or website that you open yourself."
        ),
    },
    "hi": {
        "url": (
            "जांच में कोई बड़ा जोखिम संकेत नहीं मिला। "
            "यह वेबसाइट असली होने की पुष्टि नहीं करती है, और इसके पेज की सामग्री की जांच नहीं की गई है।"
        ),
        "text": (
            "इस संदेश में कोई बड़ा जोखिम संकेत नहीं मिला। "
            "इससे यह सत्यापित नहीं होता कि भेजने वाला या संदेश असली है।"
        ),
        "next_step": (
            "यदि इसमें पैसे, लॉगिन या व्यक्तिगत डेटा शामिल है, तो स्वयं आधिकारिक ऐप या वेबसाइट खोलकर सत्यापित करें।"
        ),
    },
}


def get_low_verdict_note(scan_type: ScanType, language: str = "en") -> str:
    lang = "hi" if language == "hi" else "en"
    key = "url" if scan_type == ScanType.URL else "text"
    return f"{VERDICT_NOTES[lang][key]} {VERDICT_NOTES[lang]['next_step']}"


def get_unable_to_assess_summary(language: str = "en") -> str:
    if language == "hi":
        return "हम इसका विश्वासपूर्वक आकलन नहीं कर सके। इसका मतलब यह नहीं है कि यह सुरक्षित है।"
    return "We couldn't assess this confidently. This does not mean it is safe."


def build_default_recommendations(
    risk_level: RiskLevel,
    category: ScamCategory,
    scan_type: ScanType,
) -> list[Recommendation]:
    if risk_level == RiskLevel.UNABLE_TO_ASSESS:
        return [
            Recommendation(
                priority=1,
                action="Verify through an official app, website, or phone number you look up yourself",
                reason="We could not complete a full assessment from the available evidence or checks.",
                incident_stage="prevent",
            ),
            Recommendation(
                priority=2,
                action="Do not click links, pay money, or share OTPs, PINs, or passwords",
                reason="Treat unverified messages or links cautiously until independently confirmed.",
                incident_stage="prevent",
            ),
            Recommendation(
                priority=3,
                action="Add more context (full message, sender details, or link) and retry",
                reason="Complete context helps run both rule and AI checks reliably.",
                incident_stage="prevent",
            ),
        ]

    if risk_level == RiskLevel.LOW:
        return [
            Recommendation(
                priority=1,
                action="Verify independently before acting on money, login, or personal data requests",
                reason="Low risk indicators mean no major red flags were detected, not that the source is verified genuine.",
                incident_stage="prevent",
            ),
        ]

    recs: list[Recommendation] = []
    if scan_type == ScanType.URL:
        recs.append(
            Recommendation(
                priority=1,
                action="Do not open the link or enter passwords, OTPs, or payment details",
                reason="Suspicious or unverified links may steal credentials or trigger fraudulent payments.",
                incident_stage="prevent",
            )
        )
    else:
        recs.append(
            Recommendation(
                priority=1,
                action="Do not click links, call numbers in the message, or share OTP/PIN/passwords",
                reason="Scammers impersonate trusted brands and create urgency to bypass verification.",
                incident_stage="prevent",
            )
        )

    if category == ScamCategory.DIGITAL_ARREST_EXTORTION:
        recs.append(
            Recommendation(
                priority=2,
                action="Hang up immediately — no police, CBI, or court conducts 'digital arrests' or collects money on video calls",
                reason="Law enforcement never asks you to transfer money to a 'safe account'.",
                incident_stage="respond",
            )
        )
    elif category == ScamCategory.UPI_PAYMENT_FRAUD:
        recs.append(
            Recommendation(
                priority=2,
                action="Never scan a QR code or enter your UPI PIN to receive money",
                reason="UPI PIN and QR scan authorization are only used for sending money, never receiving.",
                incident_stage="prevent",
            )
        )
    elif category == ScamCategory.MALWARE_LINK:
        recs.append(
            Recommendation(
                priority=2,
                action="Do not install APK files or remote-access apps (AnyDesk, TeamViewer, QuickSupport)",
                reason="These allow scammers to read OTPs and control your phone remotely.",
                incident_stage="prevent",
            )
        )
    else:
        recs.append(
            Recommendation(
                priority=2,
                action="Verify directly using the official app, bank website, or helpline number from your card/statement",
                reason="Independent verification prevents falling for impersonation and fake offers.",
                incident_stage="prevent",
            )
        )

    recs.append(
        Recommendation(
            priority=3,
            action="If you already paid or shared credentials, contact your bank immediately, call 1930, and report at cybercrime.gov.in",
            reason="Reporting quickly improves the chance of freezing fraudulent transfers.",
            incident_stage="respond",
        )
    )
    return recs
