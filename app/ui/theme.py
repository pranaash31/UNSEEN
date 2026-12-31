"""
Sovereign Intelligence Design Language (PySide6 Theme & Palette)
Subsystem 7: NIA Investigator Command Center UI (SIH1744 / NIA)
"""

from __future__ import annotations

SOVEREIGN_PALETTE = {
    "canvas": "#0D1117",            # Obsidian slate canvas
    "panel": "#161B22",             # Elevated panels
    "border": "#30363D",            # 1px hairline borders
    "cobalt": "#2563EB",            # Official cobalt accent
    "emerald": "#059669",           # Emerald integrity badge
    "crimson": "#DC2626",           # Tamper / compromised alert
    "amber": "#D97706",             # Classification / warning accent
    "text_primary": "#E6EDF3",
    "text_muted": "#8B949E",
    "radius": "4px",                # Sharp 4px geometry
}

SOVEREIGN_QSS = f"""
QWidget {{
    background-color: {SOVEREIGN_PALETTE["canvas"]};
    color: {SOVEREIGN_PALETTE["text_primary"]};
    font-family: "Inter", "SF Pro Text", "Segoe UI", sans-serif;
    font-size: 13px;
}}
QFrame#ElevatedPanel, QFrame#CustodyBanner {{
    background-color: {SOVEREIGN_PALETTE["panel"]};
    border: 1px solid {SOVEREIGN_PALETTE["border"]};
    border-radius: {SOVEREIGN_PALETTE["radius"]};
}}
QPushButton {{
    background-color: {SOVEREIGN_PALETTE["cobalt"]};
    color: #FFFFFF;
    border: none;
    border-radius: {SOVEREIGN_PALETTE["radius"]};
    padding: 6px 14px;
    font-weight: 600;
}}
QPushButton:hover {{
    background-color: #1D4ED8;
}}
"""
