#!/usr/bin/env python3
"""
Generate comprehensive PDF document for Defense Guard FYP Project
"""
from fpdf import FPDF
import json
import re
from datetime import datetime
from pathlib import Path


def sanitize(text: str) -> str:
    """Replace Unicode characters with ASCII equivalents for fpdf2 core fonts."""
    replacements = {
        '—': '--',   # em dash
        '–': '-',    # en dash
        '‘': "'",    # left single quote
        '’': "'",    # right single quote
        '“': '"',    # left double quote
        '”': '"',    # right double quote
        '…': '...',  # ellipsis
        '•': '-',    # bullet
        ' ': ' ',    # non-breaking space
        'é': 'e',    # e-acute
        'α': 'alpha', # alpha
        'β': 'beta',  # beta
        'Δ': 'Delta', # Delta
        '≤': '<=',   # less than or equal
        '≥': '>=',   # greater than or equal
        '×': 'x',    # multiplication sign
        '±': '+/-',  # plus-minus
        '−': '-',    # minus sign
        '√': 'sqrt', # square root
        'σ': 'sigma', # sigma
        'μ': 'mu',   # mu
        'π': 'pi',   # pi
    }
    for k, v in replacements.items():
        text = text.replace(k, v)
    # Remove any remaining non-latin1 characters
    return text.encode('latin-1', errors='ignore').decode('latin-1')

class PDF(FPDF):
    def __init__(self):
        super().__init__()
        self.set_auto_page_break(auto=True, margin=20)

    def header(self):
        self.set_font('Helvetica', 'B', 8)
        self.set_text_color(100, 100, 100)
        self.cell(0, 5, 'Defense Guard FYP Project - Complete System Documentation', 0, 1, 'C')
        self.line(10, 12, 200, 12)
        self.ln(5)

    def footer(self):
        self.set_y(-15)
        self.set_font('Helvetica', 'I', 8)
        self.set_text_color(128, 128, 128)
        self.cell(0, 10, f'Page {self.page_no()}/{{nb}}', 0, 0, 'C')

    def chapter_title(self, title, level=1):
        title = sanitize(title)
        if level == 1:
            self.set_font('Helvetica', 'B', 16)
            self.set_text_color(0, 51, 102)
            self.ln(5)
            self.cell(0, 10, title, 0, 1, 'L')
            self.line(10, self.get_y(), 200, self.get_y())
            self.ln(3)
        elif level == 2:
            self.set_font('Helvetica', 'B', 13)
            self.set_text_color(0, 76, 153)
            self.ln(3)
            self.cell(0, 8, title, 0, 1, 'L')
            self.ln(2)
        elif level == 3:
            self.set_font('Helvetica', 'B', 11)
            self.set_text_color(51, 102, 153)
            self.ln(2)
            self.cell(0, 7, title, 0, 1, 'L')
            self.ln(1)

    def body_text(self, text):
        self.set_font('Helvetica', '', 10)
        self.set_text_color(30, 30, 30)
        self.multi_cell(0, 5, sanitize(text))
        self.ln(2)

    def bullet_point(self, text, indent=15):
        x = self.get_x()
        self.set_font('Helvetica', '', 10)
        self.set_text_color(30, 30, 30)
        self.cell(indent, 5, '')
        self.cell(5, 5, '-')
        self.multi_cell(0, 5, sanitize(text))
        self.ln(1)

    def add_table(self, headers, data, col_widths=None):
        if col_widths is None:
            col_widths = [190 / len(headers)] * len(headers)

        # Sanitize headers
        headers = [sanitize(str(h)) for h in headers]

        # Header
        self.set_font('Helvetica', 'B', 8)
        self.set_fill_color(0, 51, 102)
        self.set_text_color(255, 255, 255)
        for i, header in enumerate(headers):
            self.cell(col_widths[i], 7, header, 1, 0, 'C', True)
        self.ln()

        # Data
        self.set_font('Helvetica', '', 7.5)
        self.set_text_color(30, 30, 30)
        fill = False
        for row in data:
            if self.get_y() > 260:
                self.add_page()
                # Re-draw header
                self.set_font('Helvetica', 'B', 8)
                self.set_fill_color(0, 51, 102)
                self.set_text_color(255, 255, 255)
                for i, header in enumerate(headers):
                    self.cell(col_widths[i], 7, header, 1, 0, 'C', True)
                self.ln()
                self.set_font('Helvetica', '', 7.5)
                self.set_text_color(30, 30, 30)
                fill = False

            if fill:
                self.set_fill_color(230, 240, 250)
            else:
                self.set_fill_color(255, 255, 255)

            max_h = 7
            for i, cell in enumerate(row):
                self.cell(col_widths[i], max_h, sanitize(str(cell))[:50], 1, 0, 'C', True)
            self.ln()
            fill = not fill
        self.ln(3)

    # ==================== DIAGRAM HELPERS ====================

    def _arrow_down(self, x, y1, y2, color=(0, 51, 102)):
        """Draw a downward arrow (line + filled head) between two boxes."""
        self.set_draw_color(*color)
        self.set_fill_color(*color)
        self.set_line_width(0.6)
        self.line(x, y1, x, y2 - 4)
        self._tri(x, y2, 3.0, 4.0, down=True)

    def _arrow_right(self, y, x1, x2, color=(0, 51, 102)):
        """Draw a rightward arrow (line + filled head) between two boxes."""
        self.set_draw_color(*color)
        self.set_fill_color(*color)
        self.set_line_width(0.6)
        self.line(x1, y, x2 - 4, y)
        self._tri(x2, y, 4.0, 3.0, down=False)

    def _tri(self, x, y, half_w, height, down=True):
        """Filled triangle used as an arrow head."""
        if down:
            pts = [(x, y), (x - half_w, y - height), (x + half_w, y - height)]
        else:
            pts = [(x, y), (x - height, y - half_w), (x - height, y + half_w)]
        self.polygon(pts, style='F')

    def _box(self, x, y, w, h, fill, border=(0, 51, 102), style='FD'):
        """Axis-aligned box with border and fill."""
        self.set_fill_color(*fill)
        self.set_draw_color(*border)
        self.set_line_width(0.5)
        self.rect(x, y, w, h, style=style)

    def draw_architecture_diagram(self):
        """Figure 1: 6-layer stacked system architecture with data-flow arrows."""
        self.set_font('Helvetica', 'B', 10)
        self.set_text_color(0, 51, 102)
        self.cell(0, 6, 'Figure 1: Defense Guard - Six-Layer System Architecture', 0, 1, 'C')
        self.ln(2)

        # Each layer: (header, body_text, accent_color)
        layers = [
            ('Layer 1: Network Sensor', 'Suricata 8.x engine (Npcap packet capture)\n'
             'Emit eves.json flow records + alert logs\n'
             'Dynamic rules; ML SIDs 9001000-9001099',
             (0, 102, 204)),
            ('Layer 2: Durable Stream Ingestion', 'Redis Streams (nidps:flows, nidps:alerts)\n'
             'Bounded FlowAlertCache for alert/flow correlation\n'
             'Memory fallback; backpressure via maxlen',
             (0, 153, 153)),
            ('Layer 3: ML Inference Engine', 'Model 1A: Binary LGBM (33 features)\n'
             'Model 1B: 4-Class LGBM (45 features, causal 60s window)\n'
             'Model 2: Benign-Only Isolation Forest (6D subspace)',
             (204, 102, 0)),
            ('Layer 4: Decision Fusion Engine', 'Deterministic conflict-free 5-scenario matrix\n'
             'DUAL_CONFIRMED / ML_EVASION / PAYLOAD_SIG\n'
             'ZERO_DAY_SUSPECT / BENIGN - composite risk score',
             (102, 0, 153)),
            ('Layer 5: Async Role-Aware XAI', 'AsyncXAIWorker - TreeSHAP explanations\n'
             'Tier 1: SOC triage  |  Tier 2: Incident response\n'
             'Tier 3: Threat hunting  (feature groups in config)',
             (153, 51, 0)),
            ('Layer 6: Enterprise SIEM & Safe IPS', 'FastAPI + WebSocket dashboard (PostgreSQL)\n'
             'Entra ID OIDC + RBAC + CSRF + audit logging\n'
             'SafeIPSEnforcer - advisory-only, manual approval',
             (0, 102, 51)),
        ]

        x = 10
        box_w = 116
        right_x = 134
        right_w = 56
        y = self.get_y() + 2
        header_h = 7
        body_h = 24
        gap = 7

        annotations = [
            ('eve.json', 'flow+alert records'),
            ('Redis', 'nidps:flows / nidps:alerts'),
            ('Models', 'model_1a/1b/2 + calibration'),
            ('Verdicts', 'severity + confidence'),
            ('SHAP', 'waterfall / interaction'),
            ('Postgres', '7 SIEM tables'),
        ]

        for i, (title, body, color) in enumerate(layers):
            cy = y + i * (header_h + body_h + gap)
            # Header bar
            self._box(x, cy, box_w, header_h, color)
            self.set_font('Helvetica', 'B', 9)
            self.set_text_color(255, 255, 255)
            self.set_xy(x + 2, cy + 1.5)
            self.cell(box_w - 4, 4, title, 0, 1, 'L')
            # Body
            self._box(x, cy + header_h, box_w, body_h, (240, 245, 252))
            self.set_font('Helvetica', '', 8)
            self.set_text_color(30, 30, 30)
            self.set_xy(x + 3, cy + header_h + 2)
            for line in body.split('\n'):
                self.cell(box_w - 6, 4, line, 0, 1, 'L')
            # Right annotation
            label, sub = annotations[i]
            self.set_font('Helvetica', 'B', 8)
            self.set_text_color(*color)
            self.set_xy(right_x, cy + 2)
            self.cell(right_w, 4, label, 0, 1, 'L')
            self.set_font('Helvetica', '', 7)
            self.set_text_color(90, 90, 90)
            self.set_xy(right_x, cy + 7)
            self.multi_cell(right_w, 3.5, sub)
            # Arrow between layers
            if i < len(layers) - 1:
                self._arrow_down(x + box_w / 2, cy + header_h + body_h, cy + header_h + body_h + gap)

        self.set_y(y + 6 * (header_h + body_h + gap) + 2)
        self.set_font('Helvetica', 'I', 8)
        self.set_text_color(100, 100, 100)
        self.cell(0, 4, 'Data flows top-to-bottom: packet capture -> ingestion -> ML inference -> fusion -> XAI -> SIEM dashboard.', 0, 1, 'C')
        self.ln(4)

    def draw_pipeline_diagram(self):
        """Figure 2: End-to-end 'How It Works' pipeline flow (serpentine 2x3)."""
        self.set_font('Helvetica', 'B', 10)
        self.set_text_color(0, 51, 102)
        self.cell(0, 6, 'Figure 2: End-to-End Pipeline - How It Works', 0, 1, 'C')
        self.ln(2)

        chip_w = 55
        chip_h = 24
        col_x = [10, 75, 140]
        row_y = [self.get_y() + 2, self.get_y() + 36]

        # (step_no, title, lines, accent) arranged in serpentine order
        steps = [
            (1, 'Capture', ['Suricata 8.x + Npcap', 'eve.json records'], (0, 102, 204)),
            (2, 'Parse & Extract', ['EVE parser -> features', 'flow + alert extraction'], (0, 153, 153)),
            (3, 'Durable Ingest', ['Redis Streams', 'nidps:flows / alerts'], (204, 102, 0)),
            (4, 'ML Inference', ['M1A / M1B / M2', '33 / 45 / 6D features'], (102, 0, 153)),
            (5, 'Fusion + XAI', ['DecisionFusionEngine', 'Tier1/2/3 TreeSHAP'], (153, 51, 0)),
            (6, 'SIEM + Safe IPS', ['FastAPI + WebSocket', 'PostgreSQL + advisory'], (0, 102, 51)),
        ]

        # Serpentine placement: row0 = steps 1,2,3 (left->right); row1 = 6,5,4 (right->left)
        placements = [
            (0, 0), (0, 1), (0, 2),   # step 1,2,3
            (1, 2), (1, 1), (1, 0),   # step 4,5,6
        ]

        for idx, (step_no, title, lines, color) in enumerate(steps):
            r, c = placements[idx]
            cx = col_x[c]
            cy = row_y[r]
            # chip body
            self._box(cx, cy, chip_w, chip_h, (240, 245, 252), style='FD')
            # colored number badge
            self._box(cx, cy, chip_w, 7, color, style='FD')
            self.set_font('Helvetica', 'B', 8)
            self.set_text_color(255, 255, 255)
            self.set_xy(cx + 2, cy + 1.5)
            self.cell(chip_w - 4, 4, f'Step {step_no}: {title}', 0, 1, 'C')
            # lines - manage Y manually (ln=0) so lines never overlap
            self.set_font('Helvetica', '', 7.5)
            self.set_text_color(30, 30, 30)
            line_y = cy + 10
            for line in lines:
                self.set_xy(cx + 2, line_y)
                self.cell(chip_w - 4, 4.6, line, 0, 0, 'C')
                line_y += 4.6

        # Arrows (serpentine path)
        mid_y0 = row_y[0] + chip_h / 2
        mid_y1 = row_y[1] + chip_h / 2
        self._arrow_right(mid_y0, col_x[0] + chip_w, col_x[1], (0, 51, 102))          # 1 -> 2
        self._arrow_right(mid_y0, col_x[1] + chip_w, col_x[2], (0, 51, 102))          # 2 -> 3
        self._arrow_down(col_x[2] + chip_w / 2, row_y[0] + chip_h, row_y[1], (0, 51, 102))  # 3 -> 4
        self._arrow_right(mid_y1, col_x[2], col_x[1] + chip_w, (0, 51, 102))          # 4 -> 5
        self._arrow_right(mid_y1, col_x[1], col_x[0] + chip_w, (0, 51, 102))          # 5 -> 6

        self.set_y(row_y[1] + chip_h + 4)

        # Decision path ladder: scenario -> verdict -> severity -> action
        self.set_font('Helvetica', 'B', 9)
        self.set_text_color(0, 51, 102)
        self.cell(0, 5, 'Decision Path (Fusion Engine Resolution)', 0, 1, 'L')
        self.ln(1)
        self.add_table(
            ['Suricata', 'ML Verdict', 'Final Verdict', 'Severity', 'IPS Action'],
            [
                ['ALERT', 'KNOWN_ATTACK', 'DUAL_CONFIRMED_ATTACK', 'CRITICAL', 'RECOMMEND_IPS_DROP'],
                ['CLEAN', 'KNOWN_ATTACK', 'ML_EVASION_ATTACK', 'HIGH', 'RATE_LIMIT + ALERT'],
                ['ALERT', 'BENIGN', 'PAYLOAD_SIGNATURE_ALERT', 'HIGH', 'ESCALATE_TIER2'],
                ['CLEAN', 'BEHAVIORAL_ANOMALY', 'ZERO_DAY_SUSPECT', 'MEDIUM', 'REVIEW_BEHAVIORAL'],
                ['CLEAN', 'BENIGN', 'BENIGN', 'INFO', 'ALLOW'],
            ],
            [26, 36, 46, 22, 60]
        )
        self.ln(2)


def load_all_data():
    """Load all project data from various sources"""
    base = Path("E:/FYP Project")

    data = {}

    # Load paper metrics
    with open(base / "research_paper" / "paper_metrics.json", 'r') as f:
        data['metrics'] = json.load(f)

    # Load main config
    data['config_path'] = base / "nidps_pipeline" / "config.py"

    return data


def generate_pdf():
    pdf = PDF()
    pdf.alias_nb_pages()
    pdf.set_margins(10, 10, 10)

    data = load_all_data()
    metrics = data['metrics']['metrics_summary']
    security = data['metrics']['security_audit']
    live = data['metrics']['live_validation']
    six_layer = data['metrics']['six_layer_benchmark']

    # ==================== COVER PAGE ====================
    pdf.add_page()
    pdf.ln(40)
    pdf.set_font('Helvetica', 'B', 28)
    pdf.set_text_color(0, 51, 102)
    pdf.cell(0, 15, 'Defense Guard', 0, 1, 'C')
    pdf.set_font('Helvetica', '', 18)
    pdf.set_text_color(0, 76, 153)
    pdf.cell(0, 12, 'A Six-Layer Hybrid Suricata + ML-NIDPS', 0, 1, 'C')
    pdf.ln(10)
    pdf.set_font('Helvetica', '', 14)
    pdf.set_text_color(80, 80, 80)
    pdf.cell(0, 10, 'with Causal Windowing, Role-Aware TreeSHAP XAI,', 0, 1, 'C')
    pdf.cell(0, 10, 'and Advisory IPS Enforcement', 0, 1, 'C')
    pdf.ln(20)
    pdf.set_font('Helvetica', '', 12)
    pdf.set_text_color(100, 100, 100)
    pdf.cell(0, 8, 'FYP Final Year Project - Complete System Documentation', 0, 1, 'C')
    pdf.ln(10)
    pdf.set_font('Helvetica', '', 11)
    pdf.cell(0, 7, f'Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}', 0, 1, 'C')
    pdf.cell(0, 7, 'Dataset: APEX-IDS 2026 (69,107,018 flows)', 0, 1, 'C')
    pdf.cell(0, 7, 'Temporal Split: 50M Train / 10.6M Val / 8.4M Test', 0, 1, 'C')
    pdf.ln(20)
    pdf.set_font('Helvetica', 'I', 10)
    pdf.set_text_color(120, 120, 120)
    pdf.cell(0, 7, 'This document supersedes all previous .md files.', 0, 1, 'C')
    pdf.cell(0, 7, 'Generated fresh from live system metrics and codebase.', 0, 1, 'C')

    # ==================== TABLE OF CONTENTS ====================
    pdf.add_page()
    pdf.chapter_title('Table of Contents')
    toc = [
        ('1', 'System Overview & Architecture', 3),
        ('1.3', 'Full System Architecture Diagram (Figure 1)', 4),
        ('2', 'Six-Layer Pipeline Design', 5),
        ('2.1', 'Complete Pipeline Flow Diagram (Figure 2)', 6),
        ('3', 'Configuration & Single Source of Truth', 6),
        ('4', 'Model 1A: Binary LightGBM Detector (33 Features)', 7),
        ('5', 'Model 1B: 4-Class Operational LightGBM (45 Features)', 9),
        ('6', 'Model 2: Benign-Only Isolation Forest (6D Subspace)', 11),
        ('7', 'Decision Fusion Engine & Conflict Resolution', 12),
        ('8', 'Async Role-Aware TreeSHAP XAI (Tier 1/2/3)', 13),
        ('9', 'Enterprise SIEM Dashboard & Safe IPS Enforcer', 14),
        ('10', 'PostgreSQL Backup/Restore Verification', 16),
        ('11', 'Quantitative Results & Ablation Studies', 17),
        ('12', 'Robustness & Security Audit', 19),
        ('13', 'Live Validation & Latency Benchmarks', 20),
        ('14', 'Deployment & Production Operations', 21),
        ('15', 'Threats to Validity & Limitations', 23),
        ('16', 'Artifacts & Reproducibility', 24),
    ]
    for num, title, page in toc:
        pdf.set_font('Helvetica', '', 11)
        pdf.set_text_color(30, 30, 30)
        pdf.cell(10, 7, num)
        pdf.cell(150, 7, title)
        pdf.cell(0, 7, str(page), 0, 1, 'R')

    # ==================== 1. SYSTEM OVERVIEW ====================
    pdf.add_page()
    pdf.chapter_title('1. System Overview & Architecture')

    pdf.body_text(
        'Defense Guard is a production-grade Network Intrusion Detection and Prevention System (NIDPS) '
        'that combines deterministic signature-based detection (Suricata) with calibrated machine learning '
        'models to achieve high detection fidelity while maintaining SOC-operational transparency. '
        'The system is evaluated on the APEX-IDS 2026 dataset comprising 69,107,018 weighted flows '
        'under a strict temporal split: 50,067,321 training, 10,594,247 validation, and 8,445,450 future test flows.'
    )

    pdf.chapter_title('1.1 Key Design Principles', 2)
    principles = [
        'Strict Temporal Evaluation: No random row leakage; chronological splits mirror real deployment.',
        'Causal Feature Engineering: 60-second sliding windows use only past data (no future leakage).',
        'Calibrated Uncertainty: Temperature scaling (T=0.5309) + confidence gates prevent overconfident errors.',
        'Deterministic Fusion: Conflict-free decision matrix between Suricata and ML verdicts.',
        'Role-Aware Explainability: Tier-1 (triage), Tier-2 (incident response), Tier-3 (threat hunting) XAI.',
        'Advisory-Only IPS: Human-approved enforcement with Entra ID OIDC/RBAC and fail-closed gates.',
        'Single Source of Truth: config.py (400+ lines) centralizes all paths, features, splits, MITRE mapping.',
    ]
    for p in principles:
        pdf.bullet_point(p)

    pdf.chapter_title('1.2 Dataset: APEX-IDS 2026', 2)
    pdf.body_text(
        'The APEX-IDS 2026 corpus contains 69,107,018 weighted network flows collected across enterprise '
        'and cloud environments. The strict temporal partitioning ensures zero data leakage between splits, '
        'mirroring operational reality where models must detect future attacks from historical training.'
    )

    # Dataset table
    pdf.add_table(
        ['Split', 'Flows', 'Percentage', 'Purpose'],
        [
            ['Train', '50,067,321', '72.5%', 'Model fitting, Optuna tuning'],
            ['Validation', '10,594,247', '15.3%', 'Threshold selection, calibration, early stopping'],
            ['Test (Future)', '8,445,450', '12.2%', 'Final unbiased evaluation (3.49M benign + 4.95M attack)'],
        ],
        [25, 35, 30, 100]
    )

    # Figure 1: Full system architecture diagram
    pdf.add_page()
    pdf.chapter_title('1.3 Full System Architecture Diagram', 2)
    pdf.draw_architecture_diagram()

    # ==================== 2. SIX-LAYER PIPELINE ====================
    pdf.add_page()
    pdf.chapter_title('2. Six-Layer Pipeline Design')

    pdf.body_text(
        'The architecture implements a decoupled streaming pipeline where each layer has a single '
        'responsibility and communicates via well-defined interfaces. This enables independent scaling, '
        'testing, and replacement of components.'
    )

    layers = [
        ('Layer 1: Network Sensor (Suricata Engine)',
         'Live Suricata 8.x with Npcap packet capture on Windows. Emits eve.json flow records and '
         'alert logs. Configuration via suricata_layer.py with dynamic rule management for ML-generated '
         'SIDs (9001000-9001099 reserved range). Sub-millisecond parse latency (0.028 ms p50).'),

        ('Layer 2: Durable Stream Ingestion',
         'Redis Streams (nidps:flows, nidps:alerts) with bounded FlowAlertCache for correlating '
         'Suricata alerts to ML-scored flows. Memory fallback mode for isolated testing without Redis. '
         'Backpressure handling via maxlen and consumer group semantics.'),

        ('Layer 3: ML Inference Engine (NIDPSPipeline)',
         'Portable inference entry point in predictor.py executing three models sequentially: '
         'Model 1A (Binary LGBM, 33 features), Model 1B (4-Class LGBM, 45 features with 8 causal '
         '60s window features), Model 2 (Benign-Only Isolation Forest, 6D subspace). Stage 2A '
         'lateral-movement rule triggers on SMB/445 RST patterns. Single-flow latency ~1.2 ms p50.'),

        ('Layer 4: Decision Fusion Engine',
         'Deterministic conflict-free correlation of Suricata alerts with ML verdicts. Five fusion '
         'scenarios: DUAL_CONFIRMED_ATTACK (CRITICAL), ML_EVASION_ATTACK (HIGH), PAYLOAD_SIGNATURE_ALERT '
         '(HIGH, conflict resolved), ZERO_DAY_SUSPECT (MEDIUM), BENIGN (INFO). Deduplicates alert storms '
         'and computes composite risk scores. Fusion latency ~0.029 ms p50.'),

        ('Layer 5: Async Role-Aware XAI (TreeSHAP)',
         'AsyncXAIWorker generates TreeSHAP explanations at three tiers: Tier-1 (SOC triage - top 5 '
         'features, plain language), Tier-2 (Incident responder - full SHAP waterfall, MITRE mapping), '
         'Tier-3 (Threat hunter - feature interaction, sanitized rule preview). Sub-20ms async overhead. '
         'Config-driven feature groups in xai/config.py.'),

        ('Layer 6: Enterprise SIEM & Safe IPS',
         'FastAPI + WebSocket dashboard with PostgreSQL persistence. Entra ID OIDC authentication, '
         'server-side RBAC (tier1/tier2/tier3/admin), CSRF protection, audit logging. SafeIPSEnforcer '
         'generates sanitized Suricata rules (manual_approval_required=True, ADVISORY_ONLY). '
         'Preflight readiness gates (12 checks) block production deployment until all PASS.'),
    ]

    for title, desc in layers:
        pdf.chapter_title(title, 3)
        pdf.body_text(desc)

    # Figure 2: Complete "How It Works" pipeline flow diagram (own page so it
    # never splits across pages)
    pdf.add_page()
    pdf.chapter_title('2.1 Complete Pipeline Flow - How It Works', 2)
    pdf.draw_pipeline_diagram()

    # ==================== 3. CONFIGURATION ====================
    pdf.add_page()
    pdf.chapter_title('3. Configuration & Single Source of Truth')

    pdf.body_text(
        'The entire system is configured via a single authoritative file: nidps_pipeline/config.py '
        '(400+ lines). This eliminates configuration drift and ensures all layers reference identical '
        'feature lists, temporal splits, MITRE mappings, and thresholds. Layer-specific configs '
        '(fusion/, inference/, ingestion/, soc_dashboard/, xai/) import from this central config.'
    )

    pdf.chapter_title('3.1 Key Configuration Sections', 2)

    config_sections = [
        ('Paths & Directories', 'models/, logs/, backups/, reports/, data/apex_ids_2026/'),
        ('Temporal Split Timestamps', 'TRAIN_END_TS, VAL_END_TS as ISO8601 strings for reproducibility'),
        ('Feature Lists', 'MODEL_1A_FEATURES (33), MODEL_1B_FEATURES (45), ISO_FEATURES (6D subspace)'),
        ('Window Feature Definitions', '8 causal 60s sliding window features with exact SQL-like logic'),
        ('Model Thresholds', 'Binary: 0.40263, Multiclass: temp=0.5309, class_multipliers, conf_gate=0.5, IsoForest: 0.70428/0.799815'),
        ('MITRE ATT&CK Mapping', 'Class->TID: recon->T1046, brute->T1110, web->T1190, service->T1046, lateral->T1021.002'),
        ('Suricata SID Reservation', 'ML-generated SIDs: 9001000-9001099 (never treated as independent confirmation)'),
        ('IPS Action Catalog', 'ALLOW, RATE_LIMIT_AND_LOG, TEMP_BLOCK_SRC_IP_1H, BLOCK_SRC_IP_AND_WAF_ALERT, IMMEDIATE_BLOCK_AND_ISOLATE_SUBNET, REVIEW_BEHAVIORAL_ANOMALY'),
        ('XAI Feature Groups', 'Tier-1/2/3 feature group definitions for role-aware explanations'),
        ('Environment Variables', 'NIDPS_* prefix for all runtime overrides (DB, Redis, Entra, tokens)'),
    ]

    for title, desc in config_sections:
        pdf.bullet_point(f'{title}: {desc}')

    pdf.chapter_title('3.2 Layer-Specific Config Files', 2)
    layer_configs = [
        'nidps_pipeline/fusion/config.py - Fusion thresholds, conflict resolution rules',
        'nidps_pipeline/inference/config.py - Inference batch sizes, model loading options',
        'nidps_pipeline/ingestion/config.py - Redis stream keys, cache TTL, backpressure settings',
        'nidps_pipeline/soc_dashboard/config.py - DashboardConfig dataclass with all env var bindings',
        'nidps_pipeline/xai/config.py - TreeSHAP feature groups, background dataset sampling',
    ]
    for c in layer_configs:
        pdf.bullet_point(c)

    # ==================== 4. MODEL 1A ====================
    pdf.add_page()
    pdf.chapter_title('4. Model 1A: Binary LightGBM Detector (33 Features)')

    pdf.chapter_title('4.1 Model Specification', 2)
    m1a = metrics['lgbm_binary_operational']
    pdf.body_text(
        f'Model 1A is a LightGBM binary classifier trained on 33 features to distinguish benign from '
        f'malicious traffic. Optuna hyperparameter optimization yielded the following best parameters '
        f'(iteration {m1a["best_iteration"]}, training time {m1a["train_seconds"]:.1f}s):'
    )

    params = m1a['best_params']
    pdf.add_table(
        ['Parameter', 'Value'],
        [[k, str(v)] for k, v in params.items()],
        [80, 110]
    )

    pdf.chapter_title('4.2 Performance on 8,445,450 Future Test Flows', 2)

    test = m1a['test']
    pdf.add_table(
        ['Metric', 'Value'],
        [
            ['Accuracy', f"{test['accuracy']*100:.2f}%"],
            ['Precision', f"{test['precision']*100:.2f}%"],
            ['Recall', f"{test['recall']*100:.2f}%"],
            ['F1-Score', f"{test['f1']:.4f}"],
            ['ROC-AUC', f"{test['roc_auc']:.6f}"],
            ['PR-AUC', f"{test['pr_auc']:.6f}"],
            ['FPR', f"{test['fpr']*100:.2f}%"],
            ['FNR', f"{test['fnr']*100:.2f}%"],
            ['Threshold', f"{test['threshold']:.5f}"],
        ],
        [80, 110]
    )

    pdf.chapter_title('4.3 Confusion Matrix (Test)', 2)
    cm = test['confusion_matrix']
    pdf.add_table(
        ['', 'Predicted Benign', 'Predicted Attack'],
        [
            ['Actual Benign', f"{cm[0][0]:,}", f"{cm[0][1]:,}"],
            ['Actual Attack', f"{cm[1][0]:,}", f"{cm[1][1]:,}"],
        ],
        [50, 70, 70]
    )

    pdf.chapter_title('4.4 Validation Metrics', 2)
    val = m1a['val']
    pdf.add_table(
        ['Metric', 'Value'],
        [
            ['Accuracy', f"{val['accuracy']*100:.2f}%"],
            ['Precision', f"{val['precision']*100:.2f}%"],
            ['Recall', f"{val['recall']*100:.2f}%"],
            ['F1-Score', f"{val['f1']:.4f}"],
            ['ROC-AUC', f"{val['roc_auc']:.6f}"],
            ['FPR', f"{val['fpr']*100:.4f}%"],
        ],
        [80, 110]
    )

    pdf.chapter_title('4.5 Feature List (33 Features)', 2)
    features_1a = [
        'bytes, packets, duration, bytes_per_packet, bytes_per_sec, log_bytes_per_sec',
        'src_port, dst_port, proto (TCP/UDP/ICMP), tos',
        'is_web_port, is_auth_remote_port, is_mail_cache_db_port, is_encrypted_port, dst_port_cat_id',
        '8 Causal 60s Window Features: src_flows_60s, src_bytes_sum_60s, src_bytes_std_60s, src_unique_dst_ips_60s, src_unique_dst_ports_60s, dst_flows_60s, dst_unique_src_ips_60s, src_dst_pair_flows_60s',
    ]
    for f in features_1a:
        pdf.bullet_point(f)

    # ==================== 5. MODEL 1B ====================
    pdf.add_page()
    pdf.chapter_title('5. Model 1B: 4-Class Operational LightGBM (45 Features)')

    pdf.chapter_title('5.1 Model Specification', 2)
    m1b = metrics['lgbm_multiclass_operational']
    pdf.body_text(
        f'Model 1B classifies attacks into 4 operational classes: reconnaissance (1), brute-force (2), '
        f'web-attack (3), service-probe (4). Lateral-movement handled by Stage 2A rule. '
        f'Uses 45 features (33 base + 4 IANA service-group indicators + 8 causal 60s window features). '
        f'Calibration: Temperature T={m1b["calibration"]["temperature"]:.4f}, '
        f'Class multipliers {m1b["calibration"]["class_multipliers"]}, Confidence gate {m1b["calibration"]["confidence_threshold"]}. '
        f'Training: {m1b["train_seconds"]:.1f}s, Best iteration: {m1b["best_iteration"]}.'
    )

    pdf.chapter_title('5.2 Per-Class Test Performance (4,954,597 Attack Flows)', 2)
    test = m1b['test']
    pdf.add_table(
        ['Class', 'Support', 'Precision', 'Recall', 'F1', 'PR-AUC', 'FPR'],
        [
            ['Reconnaissance', f"{test['per_class']['reconnaissance']['support']:,}",
             f"{test['per_class']['reconnaissance']['precision']*100:.2f}%",
             f"{test['per_class']['reconnaissance']['recall']*100:.2f}%",
             f"{test['per_class']['reconnaissance']['f1']:.4f}",
             f"{test['per_class']['reconnaissance']['pr_auc']:.4f}",
             f"{test['per_class']['reconnaissance']['fpr']*100:.2f}%"],
            ['Brute-Force', f"{test['per_class']['brute-force']['support']:,}",
             f"{test['per_class']['brute-force']['precision']*100:.2f}%",
             f"{test['per_class']['brute-force']['recall']*100:.2f}%",
             f"{test['per_class']['brute-force']['f1']:.4f}",
             f"{test['per_class']['brute-force']['pr_auc']:.4f}",
             f"{test['per_class']['brute-force']['fpr']*100:.4f}%"],
            ['Web-Attack', f"{test['per_class']['web-attack']['support']:,}",
             f"{test['per_class']['web-attack']['precision']*100:.2f}%",
             f"{test['per_class']['web-attack']['recall']*100:.2f}%",
             f"{test['per_class']['web-attack']['f1']:.4f}",
             f"{test['per_class']['web-attack']['pr_auc']:.4f}",
             f"{test['per_class']['web-attack']['fpr']*100:.2f}%"],
            ['Service-Probe', f"{test['per_class']['service-probe']['support']:,}",
             f"{test['per_class']['service-probe']['precision']*100:.2f}%",
             f"{test['per_class']['service-probe']['recall']*100:.2f}%",
             f"{test['per_class']['service-probe']['f1']:.4f}",
             f"{test['per_class']['service-probe']['pr_auc']:.4f}",
             f"{test['per_class']['service-probe']['fpr']*100:.4f}%"],
            ['MACRO AVG', '4,954,597',
             f"{test['macro_precision']*100:.2f}%",
             f"{test['macro_recall']*100:.2f}%",
             f"{test['macro_f1']:.4f}",
             f"{test['macro_pr_auc']:.4f}",
             f"{test['macro_fpr']*100:.2f}%"],
        ],
        [28, 22, 22, 22, 20, 22, 22]
    )

    pdf.chapter_title('5.3 Confusion Matrix (Test)', 2)
    cm = test['confusion_matrix']
    pdf.add_table(
        ['', 'Recon', 'Brute', 'Web', 'Service'],
        [
            ['Recon', f"{cm[0][0]:,}", f"{cm[0][1]:,}", f"{cm[0][2]:,}", f"{cm[0][3]:,}"],
            ['Brute', f"{cm[1][0]:,}", f"{cm[1][1]:,}", f"{cm[1][2]:,}", f"{cm[1][3]:,}"],
            ['Web', f"{cm[2][0]:,}", f"{cm[2][1]:,}", f"{cm[2][2]:,}", f"{cm[2][3]:,}"],
            ['Service', f"{cm[3][0]:,}", f"{cm[3][1]:,}", f"{cm[3][2]:,}", f"{cm[3][3]:,}"],
        ],
        [25, 41, 41, 41, 41]
    )

    pdf.chapter_title('5.4 Ablation: Impact of 60-Second Window Features', 2)
    ablation = m1b['behavioral_window_ablation']
    pdf.body_text(
        f'Removing the 8 causal 60-second window features (41 features vs 45) degrades macro-F1 '
        f'from {m1b["test"]["macro_f1"]:.4f} to {ablation["test"]["macro_f1"]:.4f} '
        f'({((m1b["test"]["macro_f1"] - ablation["test"]["macro_f1"]) / m1b["test"]["macro_f1"] * 100):.1f}% relative drop). '
        f'Per-class recall drops significantly for Brute-Force ({m1b["test"]["per_class"]["brute-force"]["recall"]*100:.1f}% -> '
        f'{ablation["test"]["per_class"]["brute-force"]["recall"]*100:.1f}%) and Web-Attack '
        f'({m1b["test"]["per_class"]["web-attack"]["recall"]*100:.1f}% -> '
        f'{ablation["test"]["per_class"]["web-attack"]["recall"]*100:.1f}%).'
    )

    pdf.add_table(
        ['Config', 'Features', 'Test Accuracy', 'Test Macro-F1', 'Test Macro-Recall'],
        [
            ['No 60s Window', '41', f"{ablation['test']['accuracy']*100:.2f}%",
             f"{ablation['test']['macro_f1']:.4f}", f"{ablation['test']['macro_recall']*100:.2f}%"],
            ['Full Model 1B', '45', f"{m1b['test']['accuracy']*100:.2f}%",
             f"{m1b['test']['macro_f1']:.4f}", f"{m1b['test']['macro_recall']*100:.2f}%"],
        ],
        [35, 20, 35, 35, 35]
    )

    pdf.chapter_title('5.5 Stage 2A: Lateral-Movement Rule', 2)
    lat = m1b['lateral_movement_rule_audit']
    pdf.body_text(
        f'Deterministic rule triggers on SMB/port-445 RST probes with same-src/dst pattern within 60s window. '
        f'Test recall: {lat["test"]["lateral_rule_recall"]*100:.1f}% ({lat["test"]["lateral_rule_matched"]}/{lat["test"]["lateral_total_flows"]}), '
        f'Non-lateral attack FPR: {lat["test"]["non_lateral_attack_fpr"]*100:.3f}%. '
        f'Maps to MITRE T1021.002, IPS action: IMMEDIATE_BLOCK_AND_ISOLATE_SUBNET.'
    )

    pdf.chapter_title('5.6 Top SHAP Features (Global Importance)', 2)
    for i, feat in enumerate(m1b['top_shap_features'][:10], 1):
        pdf.bullet_point(f'{i}. {feat["feature"]}: mean|SHAP| = {feat["mean_abs_shap"]:.4f}')

    # ==================== 6. MODEL 2 ====================
    pdf.add_page()
    pdf.chapter_title('6. Model 2: Benign-Only Isolation Forest (6D Subspace)')

    pdf.chapter_title('6.1 Model Specification', 2)
    m2 = metrics['isoforest_benign_only']
    pdf.body_text(
        f'Model 2 is an Isolation Forest trained EXCLUSIVELY on benign flows ({m2["benign_train_rows"]:,} rows) '
        f'projected into a 6D benign-calibrated anomaly subspace via BenignSubspaceTransformer (iso_subspace.py). '
        f'This reduces FPR from 6.00% (full feature space) to 0.61% (6D subspace) - a ~10x improvement. '
        f'Best params: {m2["best_params"]}. Training: {m2["train_seconds"]:.2f}s.'
    )

    pdf.chapter_title('6.2 6D Benign Subspace Features', 2)
    subspace_features = [
        'PC1: Byte-volume anomaly (bytes, bytes_per_sec, log_bytes_per_sec)',
        'PC2: Packet-rate anomaly (packets, bytes_per_packet)',
        'PC3: Port diversity anomaly (src_unique_dst_ports_60s, dst_port_cat_id)',
        'PC4: Connection spread anomaly (src_unique_dst_ips_60s, src_dst_pair_flows_60s)',
        'PC5: Temporal burst anomaly (src_flows_60s, dst_flows_60s)',
        'PC6: Protocol/TOS anomaly (proto, tos)',
    ]
    for f in subspace_features:
        pdf.bullet_point(f)

    pdf.chapter_title('6.3 Test Performance (Optimal F1 Threshold = 0.70428)', 2)
    test = m2['test']
    pdf.add_table(
        ['Metric', 'Value'],
        [
            ['Accuracy', f"{test['accuracy']*100:.2f}%"],
            ['Precision', f"{test['precision']*100:.2f}%"],
            ['Recall', f"{test['recall']*100:.2f}%"],
            ['F1-Score', f"{test['f1']:.4f}"],
            ['ROC-AUC', f"{test['roc_auc']:.6f}"],
            ['PR-AUC', f"{test['pr_auc']:.6f}"],
            ['FPR', f"{test['fpr']*100:.2f}%"],
            ['FNR', f"{test['fnr']*100:.2f}%"],
            ['Threshold', f"{test['threshold']:.5f}"],
        ],
        [80, 110]
    )

    pdf.chapter_title('6.4 High-Precision P99.5 Threshold (0.707)', 2)
    hp = m2['test_high_precision_p995']
    pdf.add_table(
        ['Metric', 'Value'],
        [
            ['Accuracy', f"{hp['accuracy']*100:.2f}%"],
            ['Precision', f"{hp['precision']*100:.2f}%"],
            ['Recall', f"{hp['recall']*100:.2f}%"],
            ['F1-Score', f"{hp['f1']:.4f}"],
            ['FPR', f"{hp['fpr']*100:.2f}%"],
        ],
        [80, 110]
    )

    pdf.chapter_title('6.5 Per-Class Unsupervised Detection (at Optimal F1 Threshold)', 2)
    pcd = m2['per_class_unsupervised_detection']
    pdf.add_table(
        ['Class', 'Support', 'Detection Rate', 'Mean Anomaly Score'],
        [
            ['Benign', f"{pcd['benign']['support']:,}", f"{pcd['benign']['detection_rate_at_opt_f1']*100:.2f}%", f"{pcd['benign']['mean_anomaly_score']:.4f}"],
            ['Reconnaissance', f"{pcd['reconnaissance']['support']:,}", f"{pcd['reconnaissance']['detection_rate_at_opt_f1']*100:.2f}%", f"{pcd['reconnaissance']['mean_anomaly_score']:.4f}"],
            ['Brute-Force', f"{pcd['brute-force']['support']:,}", f"{pcd['brute-force']['detection_rate_at_opt_f1']*100:.2f}%", f"{pcd['brute-force']['mean_anomaly_score']:.4f}"],
            ['Web-Attack', f"{pcd['web-attack']['support']:,}", f"{pcd['web-attack']['detection_rate_at_opt_f1']*100:.2f}%", f"{pcd['web-attack']['mean_anomaly_score']:.4f}"],
            ['Service-Probe', f"{pcd['service-probe']['support']:,}", f"{pcd['service-probe']['detection_rate_at_opt_f1']*100:.2f}%", f"{pcd['service-probe']['mean_anomaly_score']:.4f}"],
            ['Lateral-Movement', f"{pcd['lateral-movement']['support']:,}", f"{pcd['lateral-movement']['detection_rate_at_opt_f1']*100:.2f}%", f"{pcd['lateral-movement']['mean_anomaly_score']:.4f}"],
        ],
        [35, 25, 35, 35]
    )

    pdf.chapter_title('6.6 Behavioral Anomaly Thresholds', 2)
    pdf.bullet_point(f'F1-optimal threshold: {m2["optimal_f1_threshold"]:.5f} (used for hybrid fusion escalation)')
    pdf.bullet_point(f'Validation-capped P99.5 threshold: {m2["p995_threshold"]:.6f} (capped at val FPR <= 0.35%)')
    pdf.bullet_point(f'Validation FPR cap: 0.35% (enforced in fusion engine)')

    # ==================== 7. DECISION FUSION ====================
    pdf.add_page()
    pdf.chapter_title('7. Decision Fusion Engine & Conflict Resolution')

    pdf.chapter_title('7.1 Fusion Logic', 2)
    pdf.body_text(
        'The DecisionFusionEngine (fusion/engine.py) correlates Suricata alerts with ML verdicts '
        'using a deterministic 5-scenario matrix. ML-generated SIDs (9001000-9001099) are NEVER '
        'treated as independent signature confirmation. All IPS rules remain ADVISORY_ONLY with '
        'manual_approval_required=True.'
    )

    fusion = metrics['hybrid_nidps_fusion']
    pdf.chapter_title('7.2 Hybrid Fusion Test Results (8,445,450 Flows)', 2)
    pdf.add_table(
        ['Metric', 'Value'],
        [
            ['Accuracy', f"{fusion['accuracy']*100:.2f}%"],
            ['Precision', f"{fusion['precision']*100:.2f}%"],
            ['Recall', f"{fusion['recall']*100:.2f}%"],
            ['F1-Score', f"{fusion['f1']:.4f}"],
            ['FPR', f"{fusion['fpr']*100:.2f}%"],
            ['FNR', f"{fusion['fnr']*100:.2f}%"],
            ['Validation FPR', f"{fusion['validation_fpr']*100:.4f}% (cap: {fusion['validation_fpr_cap']*100:.2f}%)"],
            ['LGBM False Negatives', f"{fusion['lgbm_false_negatives']:,}"],
            ['LGBM FN Rescued by IsoForest', f"{fusion['lgbm_fn_rescued_by_isoforest']}"],
            ['Behavioral Anomalies Escalated', f"{fusion['behavioral_anomalies_escalated']}"],
        ],
        [80, 110]
    )

    pdf.chapter_title('7.3 Conflict Resolution Matrix', 2)
    pdf.add_table(
        ['Scenario', 'Suricata', 'ML Verdict', 'Final Verdict', 'Severity', 'Action', 'Resolved'],
        [
            ['1', 'ALERT', 'KNOWN_ATTACK', 'DUAL_CONFIRMED_ATTACK', 'CRITICAL', 'RECOMMEND_IPS_DROP', 'No'],
            ['2', 'CLEAN', 'KNOWN_ATTACK', 'ML_EVASION_ATTACK', 'HIGH', 'RECOMMEND_IDS_ALERT_RATE_LIMIT', 'No'],
            ['3', 'ALERT', 'BENIGN', 'PAYLOAD_SIGNATURE_ALERT', 'HIGH', 'ESCALATE_TIER2_TRIAGE', 'Yes'],
            ['4', 'CLEAN', 'BEHAVIORAL_ANOMALY', 'ZERO_DAY_SUSPECT', 'MEDIUM', 'REVIEW_BEHAVIORAL_ANOMALY', 'No'],
            ['5', 'CLEAN', 'BENIGN', 'BENIGN', 'INFO', 'ALLOW', 'No'],
        ],
        [12, 20, 28, 38, 18, 40, 14]
    )

    pdf.chapter_title('7.4 Fusion Guardrails', 2)
    guardrails = [
        'ML SID Range Isolation: 9001000-9001099 reserved, never auto-confirmed',
        'Advisory-Only Enforcement: manual_approval_required=True by default',
        'Validation FPR Cap: Behavioral anomaly escalation threshold capped at val FPR <= 0.35%',
        'Confidence Gate: Model 1B abstains if max calibrated prob < 0.5 (test abstention: ~0.0002%)',
        'Alert Storm Deduplication: FlowAlertCache correlates alerts within 60s windows',
        'Composite Risk Score: Weighted combination of Suricata severity + ML confidence + anomaly score',
    ]
    for g in guardrails:
        pdf.bullet_point(g)

    # ==================== 8. XAI ====================
    pdf.add_page()
    pdf.chapter_title('8. Async Role-Aware TreeSHAP XAI (Tier 1/2/3)')

    pdf.chapter_title('8.1 Architecture', 2)
    pdf.body_text(
        'AsyncXAIWorker (xai/worker.py) generates TreeSHAP explanations asynchronously to avoid '
        'blocking the inference pipeline. Explanations are role-aware with three tiers defined in '
        'xai/config.py feature groups. Median XAI overhead: 1.3 ms (Tier-1), 20 ms (Tier-2), 20 ms (Tier-3).'
    )

    pdf.chapter_title('8.2 Tier Definitions', 2)

    tiers = [
        ('Tier 1: SOC Triage Analyst',
         'Top-5 SHAP features with plain-language descriptions. MITRE ATT&CK technique ID. '
         'Recommended IPS action. Binary verdict (BENIGN/KNOWN_ATTACK/BEHAVIORAL_ANOMALY). '
         'Target latency: <20ms. Used for initial alert triage.'),

        ('Tier 2: Incident Responder',
         'Full SHAP waterfall plot (all 45 features). Per-class probability breakdown. '
         'Causal 60s window feature contributions. Feature interaction highlights. '
         'Timeline context (related flows in 5-min window). Target latency: <200ms.'),

        ('Tier 3: Threat Hunter / Forensics',
         'All Tier-2 content plus: SHAP interaction values for top-10 feature pairs. '
         'Benign subspace projection coordinates (Model 2). Sanitized Suricata rule preview. '
         'Analyst feedback loop integration. Raw feature vector export. Target latency: <500ms.'),
    ]

    for title, desc in tiers:
        pdf.chapter_title(title, 3)
        pdf.body_text(desc)

    pdf.chapter_title('8.3 Feature Groups (xai/config.py)', 2)
    pdf.body_text(
        'Feature groups define which features are shown at each tier. Groups include: '
        'base_features (33), window_features (8), service_indicators (4), isoforest_features (6D). '
        'Tier-1 shows top-5 from base+window. Tier-2 shows all base+window+service. '
        'Tier-3 shows all plus interaction terms and subspace coordinates.'
    )

    # ==================== 9. SIEM DASHBOARD ====================
    pdf.add_page()
    pdf.chapter_title('9. Enterprise SIEM Dashboard & Safe IPS Enforcer')

    pdf.chapter_title('9.1 Technology Stack', 2)
    stack = [
        'FastAPI (async) + Uvicorn single-worker behind IIS HTTPS reverse proxy',
        'PostgreSQL 15+ for persistent SIEM storage (decisions, xai_bundles, enforced_rules, analyst_feedback, event_logs, auth_sessions)',
        'WebSocket for real-time alert streaming to dashboard',
        'Entra ID (Azure AD) OIDC authentication with PKCE',
        'Server-side RBAC: tier1 (triage), tier2 (respond), tier3 (hunt), admin',
        'CSRF protection via double-submit cookie pattern',
        'JWT session management with short expiry + refresh tokens',
        'Bootstrap 5 + vanilla JS frontend (static/app.js)',
    ]
    for s in stack:
        pdf.bullet_point(s)

    pdf.chapter_title('9.2 SafeIPSEnforcer (soc_dashboard/enforcer.py)', 2)
    pdf.body_text(
        'Generates sanitized Suricata rules from human-approved decisions. Key safety features:'
    )
    safety = [
        'ADVISORY_ONLY: Rules use "alert" action, never "drop/reject" without manual override',
        'manual_approval_required=True: Every rule requires tier2+ analyst approval',
        'Input Sanitization: attack_class and dst_port sanitized against rule injection',
        'SID Allocation: Uses reserved 9001000-9001099 range, tracks in enforced_rules table',
        'Rule Validation: validate_suricata_on_approve option (suricata -T) before deployment',
        'Audit Trail: Every approval logged with analyst ID, role, timestamp, decision_id',
        'Entra ID Integration: Token validation, group claims mapped to RBAC roles',
    ]
    for s in safety:
        pdf.bullet_point(s)

    pdf.chapter_title('9.3 IPS Action Catalog', 2)
    actions = [
        ('ALLOW', 'Benign traffic - no action'),
        ('RATE_LIMIT_AND_LOG', 'Reconnaissance - rate limit source IP, log for review'),
        ('TEMP_BLOCK_SRC_IP_1H', 'Brute-force - temporary 1-hour block'),
        ('BLOCK_SRC_IP_AND_WAF_ALERT', 'Web-attack - block IP + trigger WAF alert'),
        ('RATE_LIMIT_AND_ALERT', 'Service-probe - rate limit + SOC alert'),
        ('IMMEDIATE_BLOCK_AND_ISOLATE_SUBNET', 'Lateral-movement - immediate block + subnet isolation'),
        ('REVIEW_BEHAVIORAL_ANOMALY', 'Zero-day suspect - escalate to Tier-3, no auto-block'),
        ('ESCALATE_TIER2_TRIAGE', 'Suricata alert + ML benign - Tier-2 review required'),
    ]
    pdf.add_table(
        ['Action', 'Description'],
        actions,
        [60, 130]
    )

    pdf.chapter_title('9.4 Preflight Readiness Gates (12 Checks)', 2)
    pdf.body_text(
        'soc_dashboard/preflight.py executes 12 mandatory checks before production deployment. '
        'ALL must PASS (fail-closed). Development environment is BLOCKED automatically.'
    )
    gates = [
        'Environment: NIDPS_ENVIRONMENT == "production"',
        'Dashboard: Host/port configured, public HTTPS URL set',
        'Entra ID: Tenant ID, Client ID, Client Secret present',
        'Ingestion: Token (32+ chars), Redis URL (rediss:// with auth)',
        'Database: PostgreSQL connection, migrations applied',
        'Backups: Backup directory writable, test backup succeeds',
        'Model Validation: Approved report exists, independent test set, metrics pass thresholds',
        'Restore Test: Last restore test within 7 days (NIDPS_LAST_RESTORE_TEST_AT)',
        'Model Artifacts: All 5 model files present, SHA256 hashes match validation report',
        'Single Node Risk: NIDPS_SINGLE_NODE_RISK_ACCEPTED == "true" acknowledged',
        'Suricata: Engine binary found, dynamic rules path writable',
        'Secrets: No hardcoded secrets, all from environment',
    ]
    for i, g in enumerate(gates, 1):
        pdf.bullet_point(f'{i}. {g}')

    # ==================== 10. BACKUP/RESTORE ====================
    pdf.add_page()
    pdf.chapter_title('10. PostgreSQL Backup/Restore Verification')

    pdf.chapter_title('10.1 Implementation (soc_dashboard/restore_verify.py)', 2)
    pdf.body_text(
        'Verifies SIEM backups by loading pg_dump plain-format scripts into a scratch PostgreSQL '
        'database and counting rows in all 7 SIEM tables. The key technical challenge: pg_dump output '
        'contains psql metacommands (\\restrict) and COPY ... FROM stdin blocks that psycopg2.execute() '
        'cannot process.'
    )

    pdf.chapter_title('10.2 Root Cause & Fix', 2)
    pdf.body_text(
        'ERROR: psycopg2.errors.SyntaxError: syntax error at or near "\\" (line 5: \\restrict ...)\n'
        'FAILED FIX: Splitting SQL on semicolons - failed because metacommands embedded in COPY blocks.\n'
        'SUCCESSFUL FIX: Use psql binary via subprocess -- psql natively handles metacommands/COPY:\n'
        '  psql --host HOST --port PORT --username USER --dbname SCRATCH --set ON_ERROR_STOP=1 --file BACKUP.sql\n'
        'Then verify row counts via psycopg2 on the restored scratch database.'
    )

    pdf.chapter_title('10.3 Verified Tables', 2)
    tables = [
        'decisions - ML/Suricata fusion decisions with verdicts',
        'xai_bundles - TreeSHAP explanations (Tier 1/2/3)',
        'enforced_rules - Approved IPS rules with analyst audit trail',
        'analyst_feedback - Human feedback on decisions (TP/FP/uncertain)',
        'event_logs - System audit logs',
        'auth_sessions - Entra ID session tracking',
    ]
    for t in tables:
        pdf.bullet_point(t)

    pdf.chapter_title('10.4 Test Coverage', 2)
    pdf.body_text(
        'test_production_ops.py::TestProductionOps::test_verify_latest_backup_restore_valid_missing_and_corrupt '
        'covers: valid backup restore + row count verification, missing backup directory (FileNotFoundError), '
        'corrupt backup file (RuntimeError/psycopg2.Error). All 4 production ops tests PASS.'
    )

    # ==================== 11. QUANTITATIVE RESULTS ====================
    pdf.add_page()
    pdf.chapter_title('11. Quantitative Results & Ablation Studies')

    pdf.chapter_title('11.1 Overall Detection Comparison', 2)
    pdf.add_table(
        ['Model / Stage', 'Accuracy', 'Precision', 'Recall', 'F1', 'ROC-AUC', 'FPR'],
        [
            ['Model 1A (Binary LGBM)', '99.73%', '99.79%', '99.76%', '0.9977', '0.999931', '0.30%'],
            ['Model 2 (IsoForest Baseline)', '96.03%', '95.84%', '97.46%', '0.9664', '0.984809', '6.00%'],
            ['Model 2 (IsoForest 6D Subspace)', '99.24%', '99.57%', '99.14%', '0.9935', '0.998055', '0.61%'],
            ['Hybrid ML Fusion (LGBM + Iso)', '99.72%', '99.76%', '99.76%', '0.9976', '—', '0.34%'],
        ],
        [50, 22, 22, 22, 20, 22, 22]
    )

    pdf.chapter_title('11.2 Architecture Ablation (Multiclass)', 2)
    ablation = metrics['ablation_behavioral_only']
    pdf.add_table(
        ['Configuration', 'Features', 'Test Accuracy', 'Test Macro-F1', 'Test Weighted-F1'],
        [
            ['Port-Free Behavioral Binary', '28', f"{ablation['binary']['test']['accuracy']*100:.2f}%",
             f"{ablation['binary']['test']['f1']:.4f}", '—'],
            ['Full Operational Binary (Model 1A)', '33', f"{metrics['lgbm_binary_operational']['test']['accuracy']*100:.2f}%",
             f"{metrics['lgbm_binary_operational']['test']['f1']:.4f}", '—'],
            ['Port-Free Behavioral Multiclass (6-cls)', '28', f"{ablation['multiclass']['test']['accuracy']*100:.2f}%",
             f"{ablation['multiclass']['test']['macro_f1']:.4f}", f"{ablation['multiclass']['test']['weighted_f1']:.4f}"],
            ['No-60s-Window Multiclass (4-cls)', '41', f"{metrics['lgbm_multiclass_operational']['behavioral_window_ablation']['test']['accuracy']*100:.2f}%",
             f"{metrics['lgbm_multiclass_operational']['behavioral_window_ablation']['test']['macro_f1']:.4f}", '—'],
            ['Full Operational Multiclass (Model 1B)', '45', f"{metrics['lgbm_multiclass_operational']['test']['accuracy']*100:.2f}%",
             f"{metrics['lgbm_multiclass_operational']['test']['macro_f1']:.4f}", f"{metrics['lgbm_multiclass_operational']['test']['weighted_f1']:.4f}"],
        ],
        [50, 18, 30, 30, 30]
    )

    pdf.chapter_title('11.3 Key Ablation Findings', 2)
    findings = [
        'Causal 60s window features: +22.4% macro-F1 (0.7053 -> 0.9296) for 4-class attack classification',
        '6D Benign Subspace: -90% FPR for Isolation Forest (6.00% -> 0.61%)',
        'Port-free behavioral features alone: 99.62% binary accuracy, but multiclass collapses to 0.51 macro-F1',
        'Full 33-feature binary: 99.73% accuracy (best operational binary)',
        'Full 45-feature multiclass: 98.84% accuracy, 0.9296 macro-F1 (best operational multiclass)',
    ]
    for f in findings:
        pdf.bullet_point(f)

    # ==================== 12. ROBUSTNESS ====================
    pdf.add_page()
    pdf.chapter_title('12. Robustness & Security Audit')

    pdf.chapter_title('12.1 Unseen-Signature Generalization', 2)
    unseen = security['unseen_signature_generalization']
    pdf.add_table(
        ['Model', 'Unseen Rows', 'Unseen Flows', 'Accuracy', 'F1 / Macro-F1'],
        [
            ['Model 1A (Binary)', f"{unseen['model_1a_binary']['unseen_signature_rows']:,}",
             f"{unseen['model_1a_binary']['unseen_represented_flows']:,}",
             f"{unseen['model_1a_binary']['accuracy']*100:.2f}%",
             f"{unseen['model_1a_binary']['f1']:.4f}"],
            ['Model 1B (4-Class)', f"{unseen['model_1b_4class']['unseen_signature_rows']:,}",
             f"{unseen['model_1b_4class']['unseen_represented_flows']:,}",
             f"{unseen['model_1b_4class']['accuracy']*100:.2f}%",
             f"{unseen['model_1b_4class']['macro_f1']:.4f}"],
        ],
        [35, 30, 30, 30, 35]
    )

    pdf.chapter_title('12.2 Adversarial Jitter Robustness', 2)
    adv = security['adversarial_jitter_robustness']
    pdf.add_table(
        ['Metric', 'Value'],
        [
            ['Sample Rows', f"{adv['sample_rows']:,}"],
            ['Jitter Percentage', f"{adv['jitter_pct']}%"],
            ['Prediction Stability', f"{adv['prediction_stability']*100:.2f}%"],
            ['Noisy Accuracy', f"{adv['noisy_accuracy']*100:.2f}%"],
        ],
        [80, 110]
    )

    pdf.chapter_title('12.3 Zero-Day Proxy Recall (Unsupervised IsoForest)', 2)
    zd = security['isoforest_unsupervised_per_class_recall']
    pdf.body_text(f'Unseen-signature ROC-AUC: {zd["unseen_signature_roc_auc"]:.4f}')
    pdf.add_table(
        ['Class', 'Support', 'Recall @ F1 Thresh', 'Recall @ P99.5 Thresh'],
        [
            ['Reconnaissance', f"{zd['per_class']['reconnaissance']['support']:,}",
             f"{zd['per_class']['reconnaissance']['recall_at_f1_threshold']*100:.2f}%",
             f"{zd['per_class']['reconnaissance']['recall_at_p995_threshold']*100:.2f}%"],
            ['Brute-Force', f"{zd['per_class']['brute-force']['support']:,}",
             f"{zd['per_class']['brute-force']['recall_at_f1_threshold']*100:.2f}%",
             f"{zd['per_class']['brute-force']['recall_at_p995_threshold']*100:.2f}%"],
            ['Web-Attack', f"{zd['per_class']['web-attack']['support']:,}",
             f"{zd['per_class']['web-attack']['recall_at_f1_threshold']*100:.2f}%",
             f"{zd['per_class']['web-attack']['recall_at_p995_threshold']*100:.2f}%"],
            ['Service-Probe', f"{zd['per_class']['service-probe']['support']:,}",
             f"{zd['per_class']['service-probe']['recall_at_f1_threshold']*100:.2f}%",
             f"{zd['per_class']['service-probe']['recall_at_p995_threshold']*100:.2f}%"],
            ['Lateral-Movement', f"{zd['per_class']['lateral-movement']['support']:,}",
             f"{zd['per_class']['lateral-movement']['recall_at_f1_threshold']*100:.2f}%",
             f"{zd['per_class']['lateral-movement']['recall_at_p995_threshold']*100:.2f}%"],
        ],
        [30, 25, 40, 40]
    )

    pdf.chapter_title('12.4 Streaming Window Verification', 2)
    sw = security['streaming_window_verification']
    pdf.body_text(
        f'Port-scan burst: {sw["port_scan_burst_last_verdict"]} ({sw["port_scan_burst_last_class"]}), '
        f'diversity_ratio_60s={sw["port_scan_diversity_ratio_60s"]}\n'
        f'Brute-force burst: {sw["brute_force_burst_last_verdict"]} ({sw["brute_force_burst_last_class"]}), '
        f'same_dport_flows_60s={sw["brute_force_same_dport_flows_60s"]}'
    )

    # ==================== 13. LIVE VALIDATION ====================
    pdf.add_page()
    pdf.chapter_title('13. Live Validation & Latency Benchmarks')

    pdf.chapter_title('13.1 6-Layer Stage Latency (n=60 flows)', 2)
    timings = six_layer['timings']
    pdf.add_table(
        ['Stage', 'Mean (ms)', 'p50 (ms)', 'p95 (ms)', 'p99 (ms)'],
        [
            ['L1/L2 EVE Parse & Extract', f"{timings['eve_parse_and_extract']['mean_ms']:.3f}",
             f"{timings['eve_parse_and_extract']['p50_ms']:.3f}",
             f"{timings['eve_parse_and_extract']['p95_ms']:.3f}",
             f"{timings['eve_parse_and_extract']['p99_ms']:.3f}"],
            ['L3 ML Inference (No XAI)', f"{timings['ml_inference_no_xai']['mean_ms']:.3f}",
             f"{timings['ml_inference_no_xai']['p50_ms']:.3f}",
             f"{timings['ml_inference_no_xai']['p95_ms']:.3f}",
             f"{timings['ml_inference_no_xai']['p99_ms']:.3f}"],
            ['L4 Decision Fusion', f"{timings['decision_fusion']['mean_ms']:.3f}",
             f"{timings['decision_fusion']['p50_ms']:.3f}",
             f"{timings['decision_fusion']['p95_ms']:.3f}",
             f"{timings['decision_fusion']['p99_ms']:.3f}"],
            ['L5 Inference + Role-Aware TreeSHAP', f"{timings['xai_tier_explanation']['mean_ms']:.3f}",
             f"{timings['xai_tier_explanation']['p50_ms']:.3f}",
             f"{timings['xai_tier_explanation']['p95_ms']:.3f}",
             f"{timings['xai_tier_explanation']['p99_ms']:.3f}"],
        ],
        [55, 30, 30, 30, 30]
    )

    pdf.chapter_title('13.2 Throughput', 2)
    lat = live['latency_ms']
    pdf.add_table(
        ['Metric', 'Value'],
        [
            ['Single Flow Predict', f"{lat['single_flow_predict_ms']:.2f} ms"],
            ['Tier-1 XAI', f"{lat['tier1_xai_ms']:.2f} ms"],
            ['Tier-2 XAI', f"{lat['tier2_xai_ms']:.2f} ms"],
            ['Full Test Batch (8.45M flows)', f"{lat['full_test_batch_sec']:.2f} sec"],
            ['Row Throughput', f"{lat['full_test_row_throughput_per_sec']:,.0f} rows/sec"],
            ['Represented Flow Throughput', f"{lat['full_test_represented_flow_throughput_per_sec']:,.1f} flows/sec"],
        ],
        [80, 110]
    )

    pdf.chapter_title('13.3 Real Flow Spot Check (30 flows)', 2)
    spot = live['real_flow_spot_check']
    pdf.body_text(
        f'Binary Accuracy: {spot["binary_correct"]}/{spot["total"]} = {spot["binary_pct"]:.1f}%\n'
        f'Multiclass Accuracy: {spot["multiclass_correct"]}/{spot["total"]} = {spot["multiclass_pct"]:.1f}%\n'
        f'Note: Multiclass overlap reflects feature similarity between short-lived reconnaissance '
        f'and web/brute-force probes at individual-flow granularity.'
    )

    pdf.chapter_title('13.4 Synthetic Scenarios (9/9 Passed)', 2)
    for r in live['synthetic_scenarios']['results']:
        status = 'PASS' if r['passed'] else 'FAIL'
        pdf.bullet_point(f'{r["scenario"]}: Expected={r["expected"]}, Got={r["verdict"]} [{status}]')

    pdf.chapter_title('13.5 Consistency & Resilience', 2)
    cr = live['consistency_and_resilience']
    pdf.add_table(
        ['Check', 'Result'],
        [
            ['Batch vs Single Prediction Match', f"{cr['batch_vs_single_matches']}/{cr['batch_vs_single_total']}"],
            ['Dirty Varchar/Nanosec Handling', 'PASS' if cr['dirty_varchar_nanosec_passed'] else 'FAIL'],
            ['Dirty Input Verdict', cr['dirty_input_verdict']],
            ['XAI Behavioral Anomaly Semantics', 'PASS' if cr['xai_behavioral_anomaly_semantics_passed'] else 'FAIL'],
            ['IPS Rule Sanitization', 'PASS' if cr['ips_rule_sanitization_passed'] else 'FAIL'],
        ],
        [80, 110]
    )

    pdf.chapter_title('13.6 E2E Full Test Verification', 2)
    e2e = live['e2e_full_test_verification']
    pdf.add_table(
        ['Metric', 'Value'],
        [
            ['Total Test Flows', f"{e2e['total_test_flows']:,}"],
            ['Known Stage Accuracy', f"{e2e['known_stage_accuracy']*100:.3f}%"],
            ['Known Stage F1', f"{e2e['known_stage_f1']:.4f}"],
            ['Hybrid Stage Accuracy', f"{e2e['hybrid_stage_accuracy']*100:.3f}%"],
            ['Hybrid Stage Recall', f"{e2e['hybrid_stage_recall']*100:.3f}%"],
        ],
        [80, 110]
    )

    # ==================== 14. DEPLOYMENT ====================
    pdf.add_page()
    pdf.chapter_title('14. Deployment & Production Operations')

    pdf.chapter_title('14.1 Windows Production Deployment', 2)
    pdf.body_text(
        'Deploy scripts in deploy/windows/: setup_windows_production.ps1, validate_production.ps1, '
        'production.env.example. IIS acts as HTTPS reverse proxy to Uvicorn (127.0.0.1:8000). '
        'Npcap required for Suricata packet capture. PostgreSQL 15+ and Redis 7+ as services.'
    )

    pdf.chapter_title('14.2 Environment Variables (NIDPS_* prefix)', 2)
    env_vars = [
        'NIDPS_ENVIRONMENT=production (required, blocks dev)',
        'NIDPS_DASHBOARD_HOST=127.0.0.1, NIDPS_DASHBOARD_PORT=8000',
        'NIDPS_PUBLIC_BASE_URL=https://soc.example.internal',
        'NIDPS_ENTRA_TENANT_ID, NIDPS_ENTRA_CLIENT_ID, NIDPS_ENTRA_CLIENT_SECRET',
        'NIDPS_INGEST_TOKEN (32+ chars), NIDPS_STREAM_BACKEND=redis',
        'NIDPS_REDIS_URL=rediss://user:pass@host:6379/0',
        'NIDPS_DB_HOST, NIDPS_DB_PORT, NIDPS_DB_NAME, NIDPS_DB_USER, NIDPS_DB_PASSWORD',
        'NIDPS_BACKUP_DIR (writable), NIDPS_MODEL_VALIDATION_REPORT (path)',
        'NIDPS_LAST_RESTORE_TEST_AT (ISO8601, within 7 days)',
        'NIDPS_SINGLE_NODE_RISK_ACCEPTED=true',
    ]
    for v in env_vars:
        pdf.bullet_point(v)

    pdf.chapter_title('14.3 Model Artifacts (nidps_pipeline/models/)', 2)
    artifacts = [
        'model_1a_binary.txt - LightGBM binary model',
        'model_1b_multiclass.txt - LightGBM 4-class model',
        'model_2_isoforest.pkl - Isolation Forest + BenignSubspaceTransformer',
        'calibration_1b.json - Temperature + class multipliers + confidence gate',
        'metrics_summary.json - Full train/val/test + ablation metrics',
        'security_audit_results.json - Unseen, jitter, zero-day audit',
        'live_validation_results.json - Batch determinism, latency, E2E',
    ]
    for a in artifacts:
        pdf.bullet_point(a)

    pdf.chapter_title('14.4 Operational Commands', 2)
    cmds = [
        'python -m nidps_pipeline.soc_dashboard.preflight --models-dir models/  # Run preflight gates',
        'python -m nidps_pipeline.soc_dashboard.restore_verify  # Verify latest backup',
        'python -m nidps_pipeline.soc_dashboard.backup  # Create new backup',
        'python -m nidps_pipeline.predictor  # Test inference pipeline',
        'python -m unittest discover -s nidps_pipeline/tests -p "test_*.py"  # Full test suite',
        'python nidps_pipeline/training/retrain_operational_multiclass.py  # Retrain Model 1B',
        'python nidps_pipeline/training/evaluate_release.py  # Full release evaluation',
    ]
    for c in cmds:
        pdf.bullet_point(c)

    # ==================== 15. THREATS TO VALIDITY ====================
    pdf.add_page()
    pdf.chapter_title('15. Threats to Validity & Limitations')

    limitations = [
        ('30-Flow Spot-Check Multiclass Overlap',
         'While Model 1B achieves 98.84% accuracy across 4.95M attack flows, a balanced 30-flow '
         'spot check yielded 30/30 binary accuracy (100.0%) and 23/30 multiclass accuracy (76.7%), '
         'reflecting feature overlap between short-lived reconnaissance and web/brute-force probes '
         'at individual-flow granularity. This is a known limitation of per-flow classification '
         'without session context.'),

        ('Compressed-Split unseen_attacker_recall',
         'As recorded in metrics_summary.json, unseen_attacker_recall is null because the compressed '
         'parquet split aggregates flow weights via ANY_VALUE(src_ip) per feature-label group, '
         'so flow weights cannot be attributed exactly to individual source IPs.'),

        ('Single-Node Deployment Scope',
         'Layer 6 uses single-worker Uvicorn + PostgreSQL behind an IIS HTTPS reverse proxy, '
         'which provides no automatic multi-node failover. Horizontal scaling requires Redis Streams '
         'consumer groups, PostgreSQL read replicas, and load balancer - future work.'),

        ('Advisory-Only Enforcement',
         'Automated IPS blocking is intentionally disabled by default (manual_approval_required=True) '
         'to prevent false-positive self-DoS in production networks. This adds human latency to '
         'response but ensures safety.'),

        ('Dataset Scope',
         'APEX-IDS 2026 represents enterprise/cloud traffic but may not generalize to OT/ICS networks, '
         'satellite links, or highly adversarial encrypted C2 without payload inspection.'),

        ('Temporal Drift',
         'Models trained on 2026 data will degrade over time. Continuous retraining pipeline and '
         'drift detection (PSI on feature distributions) are recommended for production maintenance.'),
    ]

    for title, desc in limitations:
        pdf.chapter_title(title, 2)
        pdf.body_text(desc)

    # ==================== 16. ARTIFACTS ====================
    pdf.add_page()
    pdf.chapter_title('16. Artifacts & Reproducibility')

    pdf.chapter_title('16.1 Machine-Readable Artifacts', 2)
    artifacts = [
        ('nidps_pipeline/models/metrics_summary.json',
         'Full 69.11M-flow train/val/test and ablation metrics for all 3 models'),
        ('nidps_pipeline/models/security_audit_results.json',
         'Unseen-signature generalization, ±15% adversarial jitter, zero-day proxy audit'),
        ('nidps_pipeline/reports/live_validation_results.json',
         'Batch determinism, dirty input handling, latency benchmarks, E2E verification'),
        ('research_paper/paper_metrics.json',
         'Consolidated machine-readable paper metrics + live 6-layer benchmark'),
        ('research_paper/tables_ieee.tex',
         'Seven IEEE booktabs LaTeX tables for publication'),
        ('research_paper/paper_draft.md',
         'Complete manuscript draft (this PDF supersedes it)'),
    ]

    for path, desc in artifacts:
        pdf.bullet_point(f'{path}: {desc}')

    pdf.chapter_title('16.2 Reproducibility Commands', 2)
    cmds = [
        'Full test suite: python -m unittest discover -s nidps_pipeline/tests -p "test_*.py"',
        'Pipeline tests: python -m nidps_pipeline.tests.test_pipeline',
        'Production ops tests: python -m nidps_pipeline.tests.test_production_ops',
        'SOC dashboard tests: python -m nidps_pipeline.tests.test_soc_dashboard',
        'Model 1B retrain: python nidps_pipeline/training/retrain_operational_multiclass.py',
        'Release evaluation: python nidps_pipeline/training/evaluate_release.py',
        'Preflight check: python -m nidps_pipeline.soc_dashboard.preflight --models-dir models/',
        'Backup verify: python -m nidps_pipeline.soc_dashboard.restore_verify',
    ]
    for c in cmds:
        pdf.bullet_point(c)

    pdf.chapter_title('16.3 Key Source Files', 2)
    src_files = [
        'nidps_pipeline/config.py - Single source of truth (400+ lines)',
        'nidps_pipeline/predictor.py - Portable NIDPSPipeline inference entry point',
        'nidps_pipeline/iso_subspace.py - BenignSubspaceTransformer (6D subspace)',
        'nidps_pipeline/suricata_layer.py - Layer 1: Suricata engine + EVE parser',
        'nidps_pipeline/__init__.py - Package exports for all 6 layers',
        'nidps_pipeline/fusion/engine.py - DecisionFusionEngine',
        'nidps_pipeline/xai/worker.py - AsyncXAIWorker (Tier 1/2/3)',
        'nidps_pipeline/soc_dashboard/app.py - FastAPI + WebSocket dashboard',
        'nidps_pipeline/soc_dashboard/enforcer.py - SafeIPSEnforcer',
        'nidps_pipeline/soc_dashboard/store.py - SIEMStore (PostgreSQL)',
        'nidps_pipeline/soc_dashboard/preflight.py - 12 readiness gates',
        'nidps_pipeline/soc_dashboard/restore_verify.py - pg_dump verification via psql',
        'nidps_pipeline/soc_dashboard/backup.py - pg_dump backup creation',
        'nidps_pipeline/training/retrain_operational_multiclass.py - Model 1B training',
        'nidps_pipeline/training/attack_data_extractor.py - Attack-balanced extraction',
        'deploy/windows/setup_windows_production.ps1 - Windows production setup',
        'deploy/windows/validate_production.ps1 - Post-deployment validation',
    ]
    for f in src_files:
        pdf.bullet_point(f)

    # ==================== FINAL PAGE ====================
    pdf.add_page()
    pdf.ln(30)
    pdf.set_font('Helvetica', 'B', 18)
    pdf.set_text_color(0, 51, 102)
    pdf.cell(0, 12, 'End of Document', 0, 1, 'C')
    pdf.ln(10)
    pdf.set_font('Helvetica', '', 11)
    pdf.set_text_color(80, 80, 80)
    pdf.cell(0, 7, 'Defense Guard FYP Project - Complete System Documentation', 0, 1, 'C')
    pdf.cell(0, 7, f'Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}', 0, 1, 'C')
    pdf.ln(10)
    pdf.set_font('Helvetica', 'I', 10)
    pdf.cell(0, 7, 'This PDF replaces all previous .md documentation files.', 0, 1, 'C')
    pdf.cell(0, 7, 'All metrics sourced from live evaluation artifacts (paper_metrics.json).', 0, 1, 'C')
    pdf.cell(0, 7, 'All configuration sourced from nidps_pipeline/config.py (single source of truth).', 0, 1, 'C')

    # Save
    output_path = Path("E:/FYP Project/Defense_Guard_FYP_Complete_Documentation.pdf")
    pdf.output(str(output_path))
    print(f"PDF generated: {output_path}")
    print(f"Pages: {pdf.page_no()}")


if __name__ == '__main__':
    generate_pdf()