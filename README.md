# CheckMate: Secure Campus Attendance System

## 📝 Project Overview

**CheckMate** is a Flask-based web application designed to provide a secure and efficient solution for student attendance. The application features a robust, multi-user system for administrators, teachers, and students, with advanced security measures to ensure attendance records are accurate and fraud-proof.

---

## ✨ Key Features

* **Role-Based Access**: The application provides tailored dashboards and functionalities for `admin`, `teacher`, and `student` roles.
* **Secure Attendance Marking**:
    * **IP-Based Verification**: Students can only mark attendance while connected to a pre-authorized campus network.
    * **Device Binding**: Prevents proxy attendance by linking a student's account to a unique device ID upon their first successful attendance mark.
    * **Emergency Code**: Teachers can provide a one-time emergency code for attendance, offering a secure backup method.
* **Attendance Session Management**: Teachers can easily create and manage time-bound attendance sessions, complete with specific network rules.
* **Comprehensive Admin Panel**: Administrators have full control over the system, including user management, password resets, device binding resets, and a detailed audit log.
* **Audit Logging**: All critical user actions and potential security events (e.g., failed logins, proxy attempts) are automatically logged for security monitoring and accountability.

---

## 🚀 Getting Started

### Prerequisites

* Python 3.x
* pip (Python package installer)

### Installation

1.  **Clone the repository:**
    ```bash
    git clone [https://github.com/your-username/your-repository-name.git](https://github.com/your-username/your-repository-name.git)
    cd your-repository-name
    ```

2.  **Create a virtual environment** (recommended):
    ```bash
    python -m venv venv
    source venv/bin/activate  # On Windows, use `venv\Scripts\activate`
    ```

3.  **Install the required packages:**
    ```bash
    pip install -r requirements.txt
    ```
    *(Note: You'll need to create a `requirements.txt` file by running `pip freeze > requirements.txt` after installing the dependencies.)*

---

## 🏃 Running the Application

1.  **Run the Flask application:**
    ```bash
    python app.py
    ```
2.  Open your web browser and navigate to `http://127.0.0.1:5002`.

---

## 🔒 Default Credentials

Upon the first run, the database will be initialized with a default administrator account.

| Role  | Username | Password |
| :---- | :------- | :------- |
| Admin | `admin`  | `Admin@123` |

*It is highly recommended to change the admin password immediately after your first login.*

---

## 🛠️ Technology Stack

* **Backend**: Flask (Python)
* **Database**: SQLite
* **Security**: Werkzeug (for password hashing)
* **Front-end**: HTML, CSS, JavaScript (basic)
