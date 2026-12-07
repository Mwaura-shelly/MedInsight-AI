#!/usr/bin/env python3

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import time

from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


# ============================================================
# APPLICATION CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

FRONTEND_FILE = BASE_DIR / "med.html"

DATABASE = BASE_DIR / "medinsight.db"

HOST = "127.0.0.1"
PORT = 8000

SESSIONS = {}

DEMO_USERNAME = "dr.demo"

DEMO_PASSWORD = os.environ.get(
    "MEDINSIGHT_DEMO_PW",
    "ChangeMe!2026"
)


# ============================================================
# DATABASE CONNECTION
# ============================================================

def get_db():

    connection = sqlite3.connect(DATABASE)

    connection.row_factory = sqlite3.Row

    return connection


def initialize_database():

    with get_db() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                salt TEXT NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS patients (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mrn TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                age INTEGER,
                sex TEXT,
                created TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS assessments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                patient_id INTEGER NOT NULL,
                author TEXT NOT NULL,
                created TEXT NOT NULL,
                input TEXT NOT NULL,
                report TEXT NOT NULL,
                FOREIGN KEY(patient_id) REFERENCES patients(id)
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                username TEXT,
                action TEXT NOT NULL,
                details TEXT
            )
        """)

        user = connection.execute(
            "SELECT username FROM users WHERE username = ?",
            (DEMO_USERNAME,)
        ).fetchone()

        if user is None:

            salt = secrets.token_hex(16)

            password_hash = hash_password(
                DEMO_PASSWORD,
                salt
            )

            connection.execute("""
                INSERT INTO users (
                    username,
                    salt,
                    password_hash
                )
                VALUES (?, ?, ?)
            """, (
                DEMO_USERNAME,
                salt,
                password_hash
            ))


# ============================================================
# PASSWORD SECURITY
# ============================================================

def hash_password(password, salt):

    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        200000
    ).hex()


def verify_password(password, salt, stored_hash):

    calculated_hash = hash_password(
        password,
        salt
    )

    return hmac.compare_digest(
        calculated_hash,
        stored_hash
    )


# ============================================================
# GENERAL HELPERS
# ============================================================

def current_time():

    return time.strftime(
        "%Y-%m-%d %H:%M:%S"
    )


def number(value):

    try:

        if value in (None, ""):
            return None

        return float(value)

    except (ValueError, TypeError):

        return None


def clean_text(value):

    if value is None:
        return ""

    return str(value).strip()


def audit(username, action, details=""):

    with get_db() as connection:

        connection.execute("""
            INSERT INTO audit (
                timestamp,
                username,
                action,
                details
            )
            VALUES (?, ?, ?, ?)
        """, (
            current_time(),
            username,
            action,
            details[:300]
        ))


# ============================================================
# TEXT ANALYSIS HELPERS
# ============================================================

def text_mentions(text, pattern):

    text = clean_text(text).lower()

    for match in re.finditer(
        pattern,
        text,
        flags=re.IGNORECASE
    ):

        preceding_text = text[
            max(0, match.start() - 35):match.start()
        ]

        if re.search(
            r"\b(no|not|denies|denied|without|negative for)"
            r"\s+(?:any\s+)?$",
            preceding_text
        ):
            continue

        return True

    return False


# ============================================================
# CLINICAL OVERSIGHT RULES
# ============================================================

RULES = [

    (
        r"chest pain|chest pressure|chest tightness|crushing",

        [
            {
                "name": "Acute coronary syndrome",
                "status": "Requires clinical consideration",
                "supporting": (
                    "Chest discomfort or pressure is documented."
                ),
                "contradicting": (
                    "The available information is insufficient "
                    "to assess this possibility."
                ),
                "to_clarify": (
                    "Clarify onset, duration, severity, radiation, "
                    "exertional pattern, cardiovascular history "
                    "and relevant investigations."
                )
            },

            {
                "name": "Pulmonary embolism",
                "status": "Requires clinical consideration",
                "supporting": (
                    "Chest symptoms are documented."
                ),
                "contradicting": (
                    "No sufficient information is available "
                    "to establish or exclude this possibility."
                ),
                "to_clarify": (
                    "Ask about breathlessness, leg swelling, "
                    "recent surgery, immobility and previous "
                    "blood clots."
                )
            },

            {
                "name": "Gastrointestinal causes",
                "status": "Alternative explanation",
                "supporting": (
                    "Some gastrointestinal conditions can "
                    "cause chest discomfort."
                ),
                "contradicting": (
                    "The available information is insufficient."
                ),
                "to_clarify": (
                    "Ask about reflux, swallowing difficulties "
                    "and the relationship with meals."
                )
            }
        ]
    ),

    (
        r"breathless|shortness of breath|difficulty breathing|dyspnea",

        [
            {
                "name": "Pulmonary embolism",
                "status": "Requires clinical consideration",
                "supporting": (
                    "Breathing difficulty is documented."
                ),
                "contradicting": (
                    "Risk factors and associated findings "
                    "have not been fully assessed."
                ),
                "to_clarify": (
                    "Ask about chest pain, leg swelling, "
                    "recent immobility, surgery and previous VTE."
                )
            },

            {
                "name": "Cardiac causes",
                "status": "Alternative explanation",
                "supporting": (
                    "Cardiac conditions can cause breathlessness."
                ),
                "contradicting": (
                    "No sufficient cardiac assessment "
                    "information is available."
                ),
                "to_clarify": (
                    "Review orthopnoea, leg swelling, "
                    "palpitations and relevant cardiac findings."
                )
            },

            {
                "name": "Respiratory conditions",
                "status": "Alternative explanation",
                "supporting": (
                    "Respiratory conditions may cause "
                    "breathing difficulty."
                ),
                "contradicting": (
                    "Further respiratory examination is needed."
                ),
                "to_clarify": (
                    "Ask about cough, wheezing, sputum, "
                    "fever and respiratory history."
                )
            }
        ]
    ),

    (
        r"headache|head pain|migraine",

        [
            {
                "name": "Subarachnoid haemorrhage",
                "status": "Important possibility to assess when indicated",
                "supporting": (
                    "Headache is documented."
                ),
                "contradicting": (
                    "The onset pattern and associated findings "
                    "are not available."
                ),
                "to_clarify": (
                    "Determine whether the headache was sudden, "
                    "severe or reached maximum intensity quickly."
                )
            },

            {
                "name": "Meningitis or encephalitis",
                "status": "Requires clinical consideration",
                "supporting": (
                    "Headache can occur with infections "
                    "affecting the nervous system."
                ),
                "contradicting": (
                    "No sufficient infection-related findings "
                    "have been provided."
                ),
                "to_clarify": (
                    "Ask about fever, neck stiffness, rash, "
                    "light sensitivity and confusion."
                )
            }
        ]
    ),

    (
        r"abdominal pain|stomach pain|belly pain|abdo pain",

        [
            {
                "name": "Acute abdominal condition",
                "status": "Requires clinical consideration",
                "supporting": (
                    "Abdominal pain is documented."
                ),
                "contradicting": (
                    "The location and examination findings "
                    "are not fully described."
                ),
                "to_clarify": (
                    "Clarify pain location, migration, severity, "
                    "vomiting, bowel changes and examination findings."
                )
            },

            {
                "name": "Urinary tract causes",
                "status": "Alternative explanation",
                "supporting": (
                    "Some urinary conditions cause abdominal pain."
                ),
                "contradicting": (
                    "Urinary symptoms have not been documented."
                ),
                "to_clarify": (
                    "Ask about painful urination, frequency, "
                    "blood in urine and flank pain."
                )
            }
        ]
    ),

    (
        r"fever|pyrexia|rigors",

        [
            {
                "name": "Infectious causes",
                "status": "Requires clinical consideration",
                "supporting": (
                    "Fever or chills are documented."
                ),
                "contradicting": (
                    "The source of infection is not established."
                ),
                "to_clarify": (
                    "Review temperature pattern, respiratory "
                    "symptoms, urinary symptoms, wounds and "
                    "other possible infection sources."
                )
            },

            {
                "name": "Inflammatory conditions",
                "status": "Alternative explanation",
                "supporting": (
                    "Some inflammatory conditions can cause fever."
                ),
                "contradicting": (
                    "No sufficient inflammatory history is available."
                ),
                "to_clarify": (
                    "Review associated joint, skin and systemic "
                    "symptoms where relevant."
                )
            }
        ]
    ),

    (
        r"dizziness|lightheaded|vertigo",

        [
            {
                "name": "Vestibular conditions",
                "status": "Alternative explanation",
                "supporting": (
                    "Dizziness is documented."
                ),
                "contradicting": (
                    "The type of dizziness has not been clarified."
                ),
                "to_clarify": (
                    "Ask whether the sensation is spinning, "
                    "imbalance or feeling faint."
                )
            },

            {
                "name": "Cardiovascular causes",
                "status": "Requires clinical consideration",
                "supporting": (
                    "Some cardiovascular conditions cause dizziness."
                ),
                "contradicting": (
                    "Blood pressure and cardiac findings "
                    "are not fully available."
                ),
                "to_clarify": (
                    "Review postural symptoms, palpitations, "
                    "blood pressure and relevant cardiac findings."
                )
            }
        ]
    ),

    (
        r"vomiting|throwing up",

        [
            {
                "name": "Gastrointestinal conditions",
                "status": "Alternative explanation",
                "supporting": (
                    "Vomiting is documented."
                ),
                "contradicting": (
                    "The underlying cause is not established."
                ),
                "to_clarify": (
                    "Ask about abdominal pain, diarrhoea, "
                    "food exposure and hydration."
                )
            },

            {
                "name": "Medication-related effects",
                "status": "Alternative explanation",
                "supporting": (
                    "Some medications can cause nausea and vomiting."
                ),
                "contradicting": (
                    "Medication details are not sufficient."
                ),
                "to_clarify": (
                    "Review recently started or changed medications."
                )
            }
        ]
    ),

    (
        r"cough|coughing",

        [
            {
                "name": "Respiratory infection",
                "status": "Alternative explanation",
                "supporting": (
                    "Cough is documented."
                ),
                "contradicting": (
                    "No sufficient infection findings are available."
                ),
                "to_clarify": (
                    "Ask about fever, sputum, duration and "
                    "associated respiratory symptoms."
                )
            },

            {
                "name": "Airway disease",
                "status": "Alternative explanation",
                "supporting": (
                    "Airway conditions can cause persistent cough."
                ),
                "contradicting": (
                    "No complete respiratory history is available."
                ),
                "to_clarify": (
                    "Ask about wheezing, triggers, allergies "
                    "and previous respiratory conditions."
                )
            }
        ]
    ),

    (
        r"fatigue|tiredness|exhaustion",

        [
            {
                "name": "Anaemia",
                "status": "Alternative explanation",
                "supporting": (
                    "Anaemia can contribute to persistent fatigue."
                ),
                "contradicting": (
                    "No blood count results have been provided."
                ),
                "to_clarify": (
                    "Review relevant symptoms and blood count "
                    "results where clinically indicated."
                )
            },

            {
                "name": "Endocrine or metabolic conditions",
                "status": "Alternative explanation",
                "supporting": (
                    "Some metabolic conditions can cause fatigue."
                ),
                "contradicting": (
                    "No relevant investigation results are available."
                ),
                "to_clarify": (
                    "Review associated symptoms, medical history "
                    "and relevant investigations."
                )
            }
        ]
    )
]


# ============================================================
# RED-FLAG RULES
# ============================================================

EMERGENCY_PATTERNS = [

    (
        r"severe chest pain|crushing chest pain|"
        r"chest pain with sweating",
        "Severe chest pain"
    ),

    (
        r"struggling to breathe|gasping for air|"
        r"severe difficulty breathing",
        "Severe breathing difficulty"
    ),

    (
        r"sudden facial drooping|sudden weakness on one side|"
        r"sudden difficulty speaking",
        "Possible stroke warning signs"
    ),

    (
        r"worst headache of my life|sudden severe headache",
        "Sudden unusually severe headache"
    ),

    (
        r"vomiting blood|blood in vomit|black tarry stool",
        "Possible gastrointestinal bleeding"
    ),

    (
        r"unconscious|loss of consciousness|"
        r"fainted and did not wake",
        "Loss of consciousness"
    ),

    (
        r"swelling of tongue|swelling of throat|throat closing",
        "Possible severe allergic reaction"
    )
]


# ============================================================
# MAIN CASE ANALYSIS
# ============================================================

def analyze_case(data):

    complaint = clean_text(data.get("complaint"))
    symptoms = clean_text(data.get("symptoms"))
    clinical_question = clean_text(
        data.get("clinical_question")
    )

    duration = clean_text(data.get("duration"))
    history = clean_text(data.get("history"))
    family = clean_text(data.get("family"))
    medications = clean_text(data.get("meds"))
    allergies = clean_text(data.get("allergies"))

    examination = clean_text(data.get("exam"))
    labs = clean_text(data.get("labs"))
    imaging = clean_text(data.get("imaging"))
    preliminary = clean_text(data.get("prelim"))

    vitals = data.get("vitals", {})

    if not isinstance(vitals, dict):
        vitals = {}

    full_text = " ".join([
        complaint,
        symptoms,
        clinical_question,
        history,
        family,
        examination,
        labs,
        imaging
    ])

    # --------------------------------------------------------
    # Initial assessment
    # --------------------------------------------------------

    if preliminary:

        initial = (
            "The preliminary assessment recorded: "
            + preliminary
            + ". Other explanations should be considered "
              "alongside the available findings."
        )

    elif complaint:

        initial = (
            "Presenting complaint: "
            + complaint
            + ". Additional information is required "
              "for a complete clinical review."
        )

    else:

        initial = (
            "No presenting complaint was recorded."
        )

    # --------------------------------------------------------
    # Alternative explanations
    # --------------------------------------------------------

    alternatives = []

    questions = []

    for pattern, possibilities in RULES:

        if text_mentions(
            complaint + " " + symptoms,
            pattern
        ):

            for possibility in possibilities:

                alternatives.append(possibility)

                questions.append(
                    possibility["to_clarify"]
                )

    # --------------------------------------------------------
    # Potentially overlooked information
    # --------------------------------------------------------

    oversights = []

    if clinical_question:

        oversights.append(
            "Unresolved clinical question: "
            + clinical_question
        )

    if preliminary and alternatives:

        oversights.append(
            "The preliminary assessment should be reviewed "
            "alongside the alternative explanations identified."
        )

    if not examination:

        oversights.append(
            "Physical examination findings are not available "
            "for comparison with the reported symptoms."
        )

    if not labs:

        oversights.append(
            "Laboratory findings have not been supplied."
        )

    if not imaging:

        oversights.append(
            "Imaging findings have not been supplied."
        )

    # --------------------------------------------------------
    # Missing information
    # --------------------------------------------------------

    missing = []

    required_fields = [
        (complaint, "Presenting complaint"),
        (symptoms, "Detailed symptom description"),
        (duration, "Symptom duration"),
        (history, "Medical and surgical history"),
        (family, "Family history"),
        (medications, "Current medications"),
        (allergies, "Allergy information"),
        (examination, "Physical examination"),
        (labs, "Laboratory results"),
        (imaging, "Imaging results")
    ]

    for value, label in required_fields:

        if not value:

            missing.append(
                label + " has not been provided."
            )

    # --------------------------------------------------------
    # Symptom follow-up questions
    # --------------------------------------------------------

    if symptoms:

        if not re.search(
            r"\b(onset|started|began|since|duration)\b",
            symptoms,
            re.I
        ):

            questions.append(
                "When did the symptoms begin?"
            )

        if not re.search(
            r"\b(severe|mild|moderate|severity|intensity|"
            r"out of 10)\b",
            symptoms,
            re.I
        ):

            questions.append(
                "How severe are the symptoms?"
            )

        if not re.search(
            r"\b(worse|better|improve|trigger|relieve|"
            r"aggravate)\b",
            symptoms,
            re.I
        ):

            questions.append(
                "What makes the symptoms better or worse?"
            )

    # --------------------------------------------------------
    # Contradictions and clarification
    # --------------------------------------------------------

    if (
        text_mentions(symptoms, r"\bfever\b")
        and text_mentions(history, r"\bno fever\b")
    ):

        oversights.append(
            "Fever is mentioned in the symptom description "
            "but denied in the medical history. Clarification "
            "is required."
        )

    if (
        text_mentions(symptoms, r"\bchest pain\b")
        and text_mentions(history, r"\bno chest pain\b")
    ):

        oversights.append(
            "Chest pain appears in the symptom description "
            "but is denied in the medical history."
        )

    # --------------------------------------------------------
    # Red flags
    # --------------------------------------------------------

    red_flags = []

    for pattern, description in EMERGENCY_PATTERNS:

        if text_mentions(full_text, pattern):

            red_flags.append({
                "text": description,
                "severity": "urgent",
                "why": (
                    "This finding requires immediate clinical "
                    "assessment."
                )
            })

    # --------------------------------------------------------
    # Vital sign review
    # --------------------------------------------------------

    temperature = number(vitals.get("temp"))
    systolic = number(vitals.get("sbp"))
    diastolic = number(vitals.get("dbp"))
    heart_rate = number(vitals.get("hr"))
    respiratory_rate = number(vitals.get("rr"))
    oxygen = number(vitals.get("spo2"))

    if temperature is not None and temperature >= 40:

        red_flags.append({
            "text": "Very high recorded temperature",
            "severity": "urgent",
            "why": "Requires prompt clinical assessment."
        })

    if systolic is not None and systolic < 90:

        red_flags.append({
            "text": "Low systolic blood pressure",
            "severity": "urgent",
            "why": "May indicate circulatory compromise."
        })

    if heart_rate is not None and heart_rate >= 130:

        red_flags.append({
            "text": "Very high recorded heart rate",
            "severity": "urgent",
            "why": "Requires assessment in clinical context."
        })

    if respiratory_rate is not None and respiratory_rate >= 30:

        red_flags.append({
            "text": "Very high respiratory rate",
            "severity": "urgent",
            "why": "May indicate significant respiratory distress."
        })

    if oxygen is not None and oxygen < 92:

        red_flags.append({
            "text": "Low recorded oxygen saturation",
            "severity": "urgent",
            "why": "Requires prompt assessment and confirmation."
        })

    # --------------------------------------------------------
    # Recommended follow-up actions
    # --------------------------------------------------------

    next_steps = [

        "Review the complete clinical history.",

        "Confirm the accuracy of the recorded symptoms.",

        "Review vital signs and physical examination findings.",

        "Consider the alternative explanations identified.",

        "Review available laboratory and imaging findings.",

        "Compare the findings with current clinical guidelines.",

        "Document the clinician's final assessment."
    ]

    if red_flags:

        next_steps.insert(
            0,
            "Arrange immediate clinical assessment through "
            "the appropriate emergency pathway."
        )

    # --------------------------------------------------------
    # Information completeness
    # --------------------------------------------------------

    recorded_fields = sum(
        1 for value, label in required_fields if value
    )

    completeness = int(
        (recorded_fields / len(required_fields)) * 100
    )

    if completeness >= 80:

        confidence_level = "More information available"

    elif completeness >= 50:

        confidence_level = "Limited information"

    else:

        confidence_level = "Insufficient information"

    limitations = (
        "The completeness percentage measures how many "
        "information fields were completed. It does not measure "
        "diagnostic accuracy or the probability of a condition."
    )

    # --------------------------------------------------------
    # Reference notes
    # --------------------------------------------------------

    references = [
        "Use current local clinical guidelines and protocols.",
        "Verify all findings against the patient's clinical context."
    ]

    # --------------------------------------------------------
    # Final report
    # --------------------------------------------------------

    report = {

        "initial": initial,

        "oversights": oversights,

        "missing": missing,

        "alternatives": alternatives,

        "red_flags": red_flags,

        "questions": list(dict.fromkeys(questions)),

        "next_steps": next_steps,

        "completeness": completeness,

        "confidence": {
            "level": confidence_level,
            "limitations": limitations
        },

        "references": references,

        "emergency": len(red_flags) > 0

    }

    return report


# ============================================================
# HTTP SERVER
# ============================================================

class MedInsightHandler(BaseHTTPRequestHandler):

    def send_json(self, data, status=200):

        response = json.dumps(
            data,
            ensure_ascii=False
        ).encode("utf-8")

        self.send_response(status)

        self.send_header(
            "Content-Type",
            "application/json; charset=utf-8"
        )

        self.send_header(
            "Content-Length",
            str(len(response))
        )

        self.send_header(
            "Cache-Control",
            "no-store"
        )

        self.end_headers()

        self.wfile.write(response)

    def read_json(self):

        try:

            length = int(
                self.headers.get("Content-Length", 0)
            )

            if length <= 0 or length > 1_000_000:
                return None

            body = self.rfile.read(length)

            return json.loads(
                body.decode("utf-8")
            )

        except (
            ValueError,
            UnicodeDecodeError,
            json.JSONDecodeError
        ):

            return None

    # --------------------------------------------------------
    # Authentication
    # --------------------------------------------------------

    def get_user(self):

        authorization = self.headers.get(
            "Authorization",
            ""
        )

        if not authorization.startswith("Bearer "):
            return None

        token = authorization[7:].strip()

        return SESSIONS.get(token)

    def require_user(self):

        username = self.get_user()

        if not username:

            self.send_json(
                {"error": "Please sign in again."},
                401
            )

            return None

        return username

    # --------------------------------------------------------
    # GET requests
    # --------------------------------------------------------

    def do_GET(self):

        path = self.path.split("?")[0]

        # Frontend
        if path in ("/", "/med.html"):

            try:

                content = FRONTEND_FILE.read_bytes()

                self.send_response(200)

                self.send_header(
                    "Content-Type",
                    "text/html; charset=utf-8"
                )

                self.send_header(
                    "Content-Length",
                    str(len(content))
                )

                self.end_headers()

                self.wfile.write(content)

            except OSError:

                self.send_json(
                    {"error": "The frontend file could not be loaded."},
                    500
                )

            return

        username = self.require_user()

        if not username:
            return

        # Patient list
        if path == "/api/patients":

            with get_db() as connection:

                rows = connection.execute("""
                    SELECT id, mrn, name, age, sex
                    FROM patients
                    ORDER BY id DESC
                """).fetchall()

            self.send_json([
                dict(row)
                for row in rows
            ])

            return

        # Assessment history
        if (
            path.startswith("/api/patients/")
            and path.endswith("/assessments")
        ):

            try:

                patient_id = int(
                    path.split("/")[3]
                )

            except (ValueError, IndexError):

                self.send_json(
                    {"error": "Invalid patient ID."},
                    400
                )

                return

            with get_db() as connection:

                patient = connection.execute(
                    "SELECT id FROM patients WHERE id = ?",
                    (patient_id,)
                ).fetchone()

                if not patient:

                    self.send_json(
                        {"error": "Patient not found."},
                        404
                    )

                    return

                rows = connection.execute("""
                    SELECT id, author, created, report
                    FROM assessments
                    WHERE patient_id = ?
                    ORDER BY id DESC
                """, (patient_id,)).fetchall()

            assessments = []

            for row in rows:

                try:

                    report = json.loads(
                        row["report"]
                    )

                except (ValueError, TypeError):

                    report = {}

                assessments.append({
                    "id": row["id"],
                    "author": row["author"],
                    "created": row["created"],
                    "report": report
                })

            self.send_json(assessments)

            return

        self.send_json(
            {"error": "Page not found."},
            404
        )

    # --------------------------------------------------------
    # POST requests
    # --------------------------------------------------------

    def do_POST(self):

        path = self.path.split("?")[0]

        data = self.read_json()

        if not isinstance(data, dict):

            self.send_json(
                {"error": "Invalid request data."},
                400
            )

            return

        # Login
        if path == "/api/login":

            username = clean_text(
                data.get("username")
            )

            password = clean_text(
                data.get("password")
            )

            with get_db() as connection:

                user = connection.execute("""
                    SELECT username, salt, password_hash
                    FROM users
                    WHERE username = ?
                """, (username,)).fetchone()

            if not user or not verify_password(
                password,
                user["salt"],
                user["password_hash"]
            ):

                self.send_json(
                    {"error": "Incorrect username or password."},
                    401
                )

                return

            token = secrets.token_urlsafe(32)

            SESSIONS[token] = username

            audit(
                username,
                "LOGIN",
                "Clinician signed in."
            )

            self.send_json({
                "token": token,
                "user": username
            })

            return

        username = self.require_user()

        if not username:
            return

        # Patient registration
        if path == "/api/patients":

            mrn = clean_text(data.get("mrn"))
            name = clean_text(data.get("name"))
            sex = clean_text(data.get("sex"))

            age_value = data.get("age")

            if not mrn or not name:

                self.send_json(
                    {"error": "MRN and patient name are required."},
                    400
                )

                return

            age = None

            if age_value not in (None, ""):

                try:

                    age = int(age_value)

                except (ValueError, TypeError):

                    self.send_json(
                        {"error": "Enter a valid age."},
                        400
                    )

                    return

                if age < 0 or age > 120:

                    self.send_json(
                        {"error": "Age must be between 0 and 120."},
                        400
                    )

                    return

            try:

                with get_db() as connection:

                    cursor = connection.execute("""
                        INSERT INTO patients (
                            mrn,
                            name,
                            age,
                            sex,
                            created
                        )
                        VALUES (?, ?, ?, ?, ?)
                    """, (
                        mrn,
                        name,
                        age,
                        sex,
                        current_time()
                    ))

                    patient_id = cursor.lastrowid

                audit(
                    username,
                    "PATIENT_REGISTERED",
                    "Patient ID: " + str(patient_id)
                )

                self.send_json({
                    "success": True,
                    "patient_id": patient_id
                }, 201)

            except sqlite3.IntegrityError:

                self.send_json(
                    {"error": "This MRN is already registered."},
                    409
                )

            return

        # Case analysis
        if path == "/api/analyze":

            try:

                patient_id = int(
                    data.get("patient_id")
                )

            except (ValueError, TypeError):

                self.send_json(
                    {"error": "Select a valid patient."},
                    400
                )

                return

            assessment = data.get("assessment")

            if not isinstance(assessment, dict):

                self.send_json(
                    {"error": "Assessment information is missing."},
                    400
                )

                return

            with get_db() as connection:

                patient = connection.execute("""
                    SELECT id, age, sex
                    FROM patients
                    WHERE id = ?
                """, (patient_id,)).fetchone()

            if not patient:

                self.send_json(
                    {"error": "Patient not found."},
                    404
                )

                return

            assessment["age"] = patient["age"]
            assessment["sex"] = patient["sex"]

            try:

                report = analyze_case(assessment)

            except Exception:

                self.send_json(
                    {"error": "The assessment could not be completed."},
                    500
                )

                return

            created = current_time()

            with get_db() as connection:

                cursor = connection.execute("""
                    INSERT INTO assessments (
                        patient_id,
                        author,
                        created,
                        input,
                        report
                    )
                    VALUES (?, ?, ?, ?, ?)
                """, (
                    patient_id,
                    username,
                    created,
                    json.dumps(assessment),
                    json.dumps(report)
                ))

                assessment_id = cursor.lastrowid

            audit(
                username,
                "ASSESSMENT_CREATED",
                "Assessment ID: " + str(assessment_id)
            )

            self.send_json(report)

            return

        self.send_json(
            {"error": "Endpoint not found."},
            404
        )

    # --------------------------------------------------------
    # Disable default request logging
    # --------------------------------------------------------

    def log_message(self, format, *args):
        return


# ============================================================
# SELF-TESTS
# ============================================================

def run_tests():

    test_cases = [

        {
            "complaint": "Chest discomfort",
            "symptoms": "Chest pain and sweating",
            "duration": "2 hours"
        },

        {
            "complaint": "Recurring headache",
            "symptoms": "Headache for three days",
            "duration": "3 days"
        },

        {
            "complaint": "Breathing difficulty",
            "symptoms": "Severe difficulty breathing",
            "duration": "1 hour"
        }

    ]

    for case in test_cases:

        result = analyze_case(case)

        assert "initial" in result
        assert "oversights" in result
        assert "missing" in result
        assert "alternatives" in result
        assert "red_flags" in result
        assert "questions" in result
        assert "next_steps" in result
        assert "confidence" in result

    assert len(
        analyze_case(test_cases[0])["red_flags"]
    ) > 0

    assert len(
        analyze_case(test_cases[2])["red_flags"]
    ) > 0


# ============================================================
# APPLICATION STARTUP
# ============================================================

def run_server():

    initialize_database()

    server = ThreadingHTTPServer(
        (HOST, PORT),
        MedInsightHandler
    )

    try:

        server.serve_forever()

    except KeyboardInterrupt:

        pass

    finally:

        server.server_close()


if __name__ == "__main__":

    if "--test" in sys.argv:

        run_tests()

    else:

        run_server()