# MedInsight AI 🩺

### Clinical Diagnostic Oversight Agent

MedInsight AI is a prototype clinical decision-support application designed to help healthcare professionals review patient assessments, identify potentially overlooked clinical information, and consider alternative explanations for reported symptoms.

## 🎯 Project Objective

The goal is to support clinical reasoning by highlighting missing information, possible red flags, and alternative clinical considerations that may deserve further investigation.

## ✨ Features

- **Patient Management:** Register and manage patient records.
- **Clinical Assessment:** Record symptoms, medical history, examination findings and investigation results.
- **Diagnostic Oversight:** Highlight potentially overlooked clinical considerations.
- **Alternative Explanations:** Present possible alternative causes for reported symptoms.
- **Red-Flag Detection:** Identify selected warning signs that require clinical attention.
- **Missing Information Detection:** Highlight incomplete assessment information.
- **Assessment History:** Store and retrieve previous assessments.
- **Authentication:** Secure clinician login.

## 🛠️ Technologies Used

- Python
- HTML
- CSS
- JavaScript
- SQLite
- HTTP Server

## 📁 Project Structure

```text
MedInsight-AI/
│
├── server.py
├── med.html
├── requirements.txt
├── README.md
└── .gitignore
```

## ⚙️ Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/Mwaura-shelly/MedInsight-AI.git
```

### 2. Enter the project directory

```bash
cd MedInsight-AI
```

### 3. Start the application

```bash
python3 server.py
```

The SQLite database is created automatically when the application starts.

### 4. Open the application

Visit:

```text
http://127.0.0.1:8000
```

### 5. Demo Login

Username: `dr.demo`

Password: `ChangeMe!2026`

Change the demo password before exposing the application beyond your local machine.

## 🧪 Testing

Run the built-in application tests:

```bash
python3 server.py --test
```

## ⚠️ Disclaimer

MedInsight AI is an experimental prototype for educational and demonstration purposes.

It is not a validated medical diagnostic system and must not replace professional medical judgment, clinical guidelines, or appropriate investigations.

The current assessment engine uses predefined clinical rules and does not independently establish diagnoses.

Only synthetic patient information should be used during testing.

## 👩‍💻 Developer

**Shelly Mwaura**

GitHub: [@Mwaura-shelly](https://github.com/Mwaura-shelly)

---

*Built as an exploration of AI-inspired clinical decision support and healthcare technology.*
