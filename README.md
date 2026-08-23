# SocialProtect

### Detect scams before they cost you.

SocialProtect is an AI-assisted scam detection and intelligence platform designed to help users identify suspicious content shared through social media and messaging platforms.

It combines AI analysis, entity extraction, website intelligence, Bright Data-powered scraping, and resilient detection workflows to produce an understandable risk assessment from suspicious messages, screenshots, payment information, and links.

> SocialProtect is a risk-assessment and awareness tool. Its results are advisory and should not be treated as definitive proof that a person, account, website, or organization is fraudulent.

---

## The Problem

Online scams are becoming increasingly convincing.

Scammers commonly use:

- Instagram and Facebook posts
- WhatsApp and Telegram messages
- Fake job opportunities
- "Like and earn" task scams
- Fake investment opportunities
- Phishing links
- Fake rewards and giveaways
- Impersonation
- QR codes and payment requests
- UPI payment instructions
- Urgency and limited-time offers

Many users only realize something is wrong **after sending money or personal information**.

Traditional keyword-based detection can also miss scams because attackers continuously change their wording, links, accounts, and tactics.

SocialProtect provides an additional layer of protection before the user takes an irreversible action.

---

# Our Solution

SocialProtect combines multiple analysis layers instead of relying on a single keyword or rule.

A user can submit:

1. A suspicious social-media message
2. A screenshot
3. A payment-related message
4. A UPI ID
5. A phone number
6. A social-media handle
7. A website URL shared through social media

The system extracts useful indicators, analyzes the context, inspects relevant websites, and produces an understandable risk assessment.

The goal is simple:

> **Give users useful warning signals before they pay, click, or share sensitive information.**

---

# Key Features

### AI Scam Detection

Analyzes the context of suspicious messages to identify scam patterns such as task fraud, phishing, fake investments, impersonation, fake rewards, and advance-fee scams.

### Screenshot Analysis

Allows users to upload screenshots from social media, messaging apps, payment requests, job offers, investment schemes, and suspicious websites for analysis.

### Payment Intelligence

Extracts useful payment-related indicators such as UPI IDs, phone numbers, payment instructions, and other supporting evidence.

### Website Intelligence

Detects URLs and analyzes available website signals such as HTTPS usage, redirects, page information, and surrounding scam context.

### Scam Intelligence

Connects extracted entities such as UPI IDs, phone numbers, social handles, and URLs to provide additional context around suspicious activity.

### Explainable Risk Assessment

Produces:

- **0–100 risk score**
- Verdict
- Detected scam type
- Reasoning
- Evidence
- Extracted entities
- Website intelligence
- Recommended action

Instead of simply saying "scam" or "safe", SocialProtect explains **why** a submission was flagged.

### Resilient Detection & Self-Healing

SocialProtect does not depend on a single scraping attempt.

The Bright Data integration includes a recovery workflow that can automatically retry when the primary collection attempt fails.

The system can demonstrate:

```text
Primary attempt
      ↓
Failure detected
      ↓
Automatic recovery / realtime retry
      ↓
Successful recovery
      ↓
Continue analysis
