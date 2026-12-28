# SocialProtect Design System — Quiet Confidence

This document is the single source of truth for SocialProtect's visual language, tokens, typography, spacing, components, and accessibility standards.

## 1. Identity & Principles

SocialProtect should feel **trustworthy, calm, clear, and carefully crafted** — inspired by the discipline of Linear, the approachability of 1Password, the clarity of Apple, and the form/table craft of Stripe.

- **Precision**: Clean alignment, crisp 1px borders, tabular numerals, consistent 4px spacing.
- **Trust**: Honest status labels, explicit separation of observed evidence, AI interpretation, external checks, and uncertainty.
- **Clarity**: Plain-language verdicts first; technical metadata tucked inside expandable disclosures.
- **Craftsmanship**: Restraint over ornament. No glowing borders, neon palettes, glassmorphism, floating decorative shapes, or oversized metric cards.

---

## 2. Color Tokens

Defined in `src/index.css` as CSS custom properties (`:root`).

### Surfaces & Backgrounds
| Token | Value | Usage |
|---|---|---|
| `--sp-bg-app` | `#F7F8FA` | Viewport canvas behind content |
| `--sp-bg-surface` | `#FFFFFF` | Primary panels, sidebar, top bar, inputs |
| `--sp-bg-secondary` | `#F1F4F7` | Subtle tinted regions, table headers, secondary controls |
| `--sp-bg-elevated` | `#FFFFFF` | Dropdowns, modals, toasts (paired with soft shadow) |

### Borders
| Token | Value | Usage |
|---|---|---|
| `--sp-border` | `#E3E7ED` | Default hairline dividers and panel borders |
| `--sp-border-strong` | `#CDD5DF` | Focusable controls, hover borders, emphasized rules |

### Typography
| Token | Value | Contrast on `#FFFFFF` | Usage |
|---|---|---|---|
| `--sp-text-primary` | `#17212B` | ~15.8:1 | Headings, primary copy, active nav |
| `--sp-text-secondary` | `#5B6777` | ~5.8:1 | Body descriptions, metadata, labels |
| `--sp-text-muted` | `#647181` | ~5.0:1 | Compact helper text, table headers |
| `--sp-text-subtle` | `#8994A2` | Non-text / placeholder | Decorative icons, disabled states, input placeholders |

### Brand
| Token | Value | Usage |
|---|---|---|
| `--sp-brand` | `#315FC5` | Primary action buttons, active links, focus ring |
| `--sp-brand-hover` | `#264DA5` | Hover state for primary actions |
| `--sp-brand-subtle` | `#EDF2FC` | Subtle active nav background, focused callouts |
| `--sp-brand-border` | `#C7D6F5` | Hairline border for brand-tinted callouts |

### Semantic Risk & Status
Colors are **never** the sole indicator of meaning — always pair with a plain-language label.

| State | Text / Foreground | Accent / Dot | Soft Background | Border |
|---|---|---|---|---|
| Low risk / positive | `#126B4A` | `#16845B` | `#EDF7F2` | `#C6E6D7` |
| Warning / suspicious | `#8F5D14` | `#B7791F` | `#FDF6E9` | `#F0DAB0` |
| High risk | `#9E3228` | `#C24135` | `#FDEEEC` | `#F3C9C4` |
| Critical risk | `#8A202D` | `#9F2635` | `#FAEAEC` | `#EBC0C6` |
| Neutral / info | `#475569` | `#64748B` | `#F1F4F7` | `#DCE2EA` |

---

## 3. Typography

- **UI Font**: `Inter` (`-apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif`)
- **Monospace Font**: `JetBrains Mono` (strictly for technical metadata: scan IDs, UPI VPAs, phone numbers, URLs, hashes)
- **Scale**:
  - `12px`: secondary metadata, timestamps, compact tags
  - `13px`: form labels, table headers, navigation items, helper text
  - `14px`: standard interface body copy & buttons
  - `16px`: important body content, verdict summaries
  - `20px`: subsection titles
  - `24px`: page section titles & verdict headlines
  - `28px`: primary page headings (`font-semibold`, tight `-0.02em` tracking)
- **Numerals**: Use `.tabular-nums` (`font-variant-numeric: tabular-nums`) for risk scores, counts, dates, and table figures.

---

## 4. Spacing, Layout & Radius

- **Spacing unit**: 4px scale (`4, 8, 12, 16, 20, 24, 32, 40, 48`).
- **Shell dimensions**:
  - Desktop sidebar: `236px`
  - Top bar: `60px`
  - Content max-width: `1200px`
  - Responsive horizontal padding: `16px` (mobile), `24px` (tablet), `32px` (desktop)
- **Border radius**:
  - Compact controls (badges, small buttons, checkboxes): `6px`
  - Standard controls (inputs, buttons, tabs, nav items): `8px`
  - Larger panels & tables: `12px`
  - Modals / dialogs: `12px`
- **Elevation**: Prefer `1px solid var(--sp-border)` over shadows. Shadows are reserved exclusively for dropdowns, dialogs, drawers, and toasts.

---

## 5. Components Inventory

### Foundation (`src/components/ui/`)
`Button`, `IconButton`, `TextInput`, `TextArea`, `Select`, `Label`, `Checkbox`, `Switch`, `Tabs`, `Tooltip`, `Dialog`, `Toast`, `Badge`, `ContentPanel`.

### Layout (`src/components/layout/`)
`AppShell`, `Sidebar`, `SidebarNavigationItem`, `TopBar`, `PageHeader`, `SectionHeader`, `PageContainer`.

### Domain (`src/components/sp/`)
`RiskBadge`, `VerdictHeader`, `RiskIndicator`, `ConfidenceIndicator`, `EvidenceCard`, `EvidenceSourceLabel`, `AnalysisStatus`, `VerificationStatus`, `FileUpload`, `RecommendationList`, `EmptyState`, `ErrorState`, `LoadingState`.

---

## 6. Motion & Accessibility

- Wrap the app in `<MotionConfig reducedMotion="user">` (Framer Motion).
- Transitions: short (`150–200ms`), restrained opacity + small `6px` vertical offset. No bouncing, pulsing, floating, or marquee animations.
- WCAG 2.2 AA compliance:
  - Normal text contrast ≥ 4.5:1; large text ≥ 3:1.
  - Visible keyboard focus ring (`:focus-visible`) on every interactive control.
  - Minimum `40px` touch height for primary interactive controls (and ≥ `24px` for compact icons).
  - Semantic landmarks (`<aside>`, `<header>`, `<nav>`, `<main>`), explicit `<label htmlFor>` bindings, `aria-current="page"` on active navigation, and `role="dialog"` / Escape dismissal on modals.
