import sqlite3
import os
import secrets
import hashlib
import logging
from datetime import datetime, timedelta, timezone

from flask import Flask, render_template, request, redirect, session, url_for
from flask_wtf.csrf import CSRFProtect
from dotenv import load_dotenv


# Load environment variables
load_dotenv()

# Security logging configuration
logging.basicConfig(
    filename="security.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    force=True
)

logger = logging.getLogger("security")
logger.setLevel(logging.INFO)

logger.info("SECURITY LOGGER TEST")

MAIL_USERNAME = os.getenv("MAIL_USERNAME")
MAIL_PASSWORD = os.getenv("MAIL_PASSWORD")

MAIL_SERVER = "smtp.gmail.com"
MAIL_PORT = 465
def send_otp_email(receiver_email, otp):
    import smtplib
    from email.mime.text import MIMEText

    subject = "Secure Student Portal - Password Reset OTP"

    body = f"""
Hello,

Your password reset OTP is: {otp}

This OTP is valid for 5 minutes.

If you did not request this password reset, please ignore this email.

Regards,
Secure Student Portal Team
"""

    message = MIMEText(body)
    message["Subject"] = subject
    message["From"] = MAIL_USERNAME
    message["To"] = receiver_email

    try:
        with smtplib.SMTP_SSL(MAIL_SERVER, MAIL_PORT, timeout=30) as server:
            print("Step 1: Connecting securely to Gmail...")
            server.ehlo()

            print("Step 2: Authenticating...")
            server.login(MAIL_USERNAME, MAIL_PASSWORD)

            print("Step 3: Sending email...")
            server.send_message(message)

            print("Step 4: Email sent successfully!")

        return True

    except Exception as e:
        print("Email sending error:", repr(e))
        return False


from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

app = Flask(__name__)

# Secret key configuration
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY")

# Session security settings
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = False

# Enable CSRF protection
csrf = CSRFProtect(app)

# Development secret key.
# We will move this to an environment variable before deployment.
app.secret_key = "secure-student-portal-dev-key-change-before-deployment"

DATABASE = "instance/student_portal.db"

def generate_otp():
    return f"{secrets.randbelow(1000000):06d}"


def hash_otp(otp):
    return hashlib.sha256(otp.encode()).hexdigest()

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():

    if request.method == "POST":

        email = request.form["email"].strip()

        connection = get_db_connection()

        # Check whether an OTP was recently requested
        previous_otp = connection.execute(
            """
            SELECT created_at
            FROM password_reset_otps
            WHERE email = ?
            """,
            (email,)
        ).fetchone()

        if previous_otp:

            created_at = datetime.strptime(
            previous_otp["created_at"],
            "%Y-%m-%d %H:%M:%S"
            ).replace(tzinfo=timezone.utc)

            current_time = datetime.now(timezone.utc)

            elapsed_seconds = (
                current_time - created_at
            ).total_seconds()

            if elapsed_seconds < 60:

                remaining_seconds = int(
                    60 - elapsed_seconds
                ) + 1

                connection.close()

                message = (
                    f"Please wait {remaining_seconds} seconds "
                    "before requesting another OTP."
                )

                return render_template(
                    "forgot_password.html",
                    message=message
                )

        session["otp_email"] = email

        student = connection.execute(
            "SELECT id FROM students WHERE email = ?",
            (email,)
        ).fetchone()

        if student:

            otp = generate_otp()
            otp_hash = hash_otp(otp)

            expires_at = (
                datetime.now(timezone.utc)
                + timedelta(minutes=5)
            ).isoformat()

            connection.execute(
                "DELETE FROM password_reset_otps WHERE email = ?",
                (email,)
            )

            connection.execute(
                """
                INSERT INTO password_reset_otps
                (email, otp_hash, expires_at)
                VALUES (?, ?, ?)
                """,
                (email, otp_hash, expires_at)
            )

            connection.commit()
            connection.close()

            if not send_otp_email(email, otp):

                connection = get_db_connection()

                connection.execute(
                    "DELETE FROM password_reset_otps WHERE email = ?",
                    (email,)
                )

                connection.commit()
                connection.close()

        else:
            connection.close()

        message = (
            "If an account exists with this email, "
            "a password reset OTP will be sent."
        )

        return render_template(
            "forgot_password.html",
            message=message
        )

    return render_template("forgot_password.html")

@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():

        email = session.get("otp_email")

        if not email:
            return redirect(url_for("forgot_password"))

        connection = get_db_connection()

        otp_record = connection.execute(
            """
            SELECT * FROM password_reset_otps
            WHERE email = ?
            """,
            (email,)
        ).fetchone()

        if not otp_record:
            connection.close()
            session.pop("otp_email", None)
            return redirect(url_for("forgot_password"))

        if request.method == "POST":

            current_time = datetime.now(timezone.utc)
            expiry_time = datetime.fromisoformat(otp_record["expires_at"])

            if current_time >= expiry_time:
                connection.execute(
                    "DELETE FROM password_reset_otps WHERE email = ?",
                    (email,)
                )
                connection.commit()
                connection.close()
                session.pop("otp_email", None)

                return render_template(
                    "verify_otp.html",
                    message="OTP has expired. Please request a new one."
                )

            entered_otp = request.form["otp"].strip()

            if hash_otp(entered_otp) == otp_record["otp_hash"]:

                connection.execute(
                    "DELETE FROM password_reset_otps WHERE email = ?",
                    (email,)
                )

                connection.commit()
                connection.close()

                session["password_reset_email"] = email
                session.pop("otp_email", None)

                return redirect(url_for("reset_password"))

            else:

                attempts = otp_record["attempts"] + 1

                if attempts >= 5:
                    connection.execute(
                        "DELETE FROM password_reset_otps WHERE email = ?",
                        (email,)
                    )
                    message = "Too many incorrect attempts. Please request a new OTP."

                else:
                    connection.execute(
                        """
                        UPDATE password_reset_otps
                        SET attempts = ?
                        WHERE email = ?
                        """,
                        (attempts, email)
                    )

                    message = f"Incorrect OTP. {5 - attempts} attempts remaining."

                connection.commit()
                connection.close()

                return render_template(
                    "verify_otp.html",
                    message=message
                )

        connection.close()

        return render_template("verify_otp.html")
@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():

    email = session.get("password_reset_email")

    if not email:
        return redirect(url_for("forgot_password"))

    if request.method == "POST":

        password = request.form["password"]
        confirm_password = request.form["confirm_password"]

        if len(password) < 8:
            return render_template(
                "reset_password.html",
                message="Password must contain at least 8 characters."
            )

        if password != confirm_password:
            return render_template(
                "reset_password.html",
                message="Passwords do not match."
            )

        password_hash = generate_password_hash(password)

        connection = get_db_connection()

        connection.execute(
            """
            UPDATE students
            SET password_hash = ?
            WHERE email = ?
            """,
            (password_hash, email)
        )

        connection.commit()
        connection.close()

        # Clear temporary password-reset session data
        session.pop("password_reset_email", None)
        session.pop("otp_email", None)

        # Redirect to login after successful password reset
        return redirect(url_for("login"))

    # Display reset password page for GET requests
    return render_template("reset_password.html")

# Database connection function
def get_db_connection():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection

# Calculate SGPA for a student in a particular semester
def calculate_sgpa(student_id, semester):

    connection = get_db_connection()

    result = connection.execute("""
        SELECT
            SUM(credits) AS total_credits,
            SUM(credit_points) AS total_credit_points
        FROM academic_results
        WHERE student_id = ?
        AND semester = ?
    """, (student_id, semester)).fetchone()

    connection.close()

    total_credits = result["total_credits"] or 0
    total_credit_points = result["total_credit_points"] or 0

    # Avoid division by zero
    if total_credits == 0:
        return None

    sgpa = total_credit_points / total_credits

    return {
        "total_credits": total_credits,
        "total_credit_points": total_credit_points,
        "sgpa": round(sgpa, 2)
    }


# Student Academic Results Page
@app.route("/student/results")
def student_results():

    # Check whether the user is logged in
    if "student_id" not in session:
        return redirect(url_for("login"))

    # Only students can access this page
    if session.get("role") != "student":
        return "Access Denied!", 403

    student_id = session["student_id"]

    connection = get_db_connection()

    # Fetch all academic results of the logged-in student
     # Get selected semester from the webpage
    selected_semester = request.args.get("semester", "all")

    # Validate semester selection
    if selected_semester not in [
        "all", "1", "2", "3", "4", "5", "6", "7", "8"
    ]:
        selected_semester = "all"

    # Fetch results based on selected semester
    if selected_semester == "all":

        results = connection.execute("""
            SELECT *
            FROM academic_results
            WHERE student_id = ?
            ORDER BY semester, subject_code
        """, (student_id,)).fetchall()

    else:

        results = connection.execute("""
            SELECT *
            FROM academic_results
            WHERE student_id = ?
            AND semester = ?
            ORDER BY subject_code
        """, (student_id, int(selected_semester))).fetchall()

    # Calculate semester-wise SGPA
    semester_sgpas = connection.execute("""
        SELECT
            semester,
            academic_year,
            SUM(credits) AS total_credits,
            SUM(credit_points) AS total_credit_points,
            ROUND(
                SUM(credit_points) / SUM(credits), 2
            ) AS sgpa
        FROM academic_results
        WHERE student_id = ?
        GROUP BY semester, academic_year
        ORDER BY semester
    """, (student_id,)).fetchall()

        # Calculate year-wise YGPA
    yearly_sgpas = connection.execute("""
        SELECT
            academic_year,
            SUM(credits) AS total_credits,
            SUM(credit_points) AS total_credit_points,
            ROUND(
                SUM(credit_points) / SUM(credits), 2
            ) AS ygpa
        FROM academic_results
        WHERE student_id = ?
        GROUP BY academic_year
        ORDER BY academic_year
    """, (student_id,)).fetchall()

       # Get selected semester from webpage
    selected_semester = request.args.get("semester", "all")

    # Validate semester selection
    if selected_semester not in [
        "all", "1", "2", "3", "4", "5", "6", "7", "8"
    ]:
        selected_semester = "all"

    # Fetch results according to semester selection
    if selected_semester == "all":

        results = connection.execute("""
            SELECT *
            FROM academic_results
            WHERE student_id = ?
            ORDER BY semester, subject_code
        """, (student_id,)).fetchall()

    else:

        results = connection.execute("""
            SELECT *
            FROM academic_results
            WHERE student_id = ?
            AND semester = ?
            ORDER BY subject_code
        """, (student_id, int(selected_semester))).fetchall()
    # Calculate overall CGPA
    cgpa_result = connection.execute("""
        SELECT
            SUM(credits) AS total_credits,
            SUM(credit_points) AS total_credit_points
        FROM academic_results
        WHERE student_id = ?
    """, (student_id,)).fetchone()
    total_credits = cgpa_result["total_credits"] or 0
    total_credit_points = cgpa_result["total_credit_points"] or 0

    cgpa = None

    if total_credits > 0:
        cgpa = round(total_credit_points / total_credits, 2)

    connection.close()

    return render_template(
        "student_results.html",
        results=results,
        semester_sgpas=semester_sgpas,
        yearly_sgpas=yearly_sgpas,
        cgpa=cgpa,
        selected_semester=selected_semester

    )
# Homepage
@app.route("/")
def home():
    return render_template("index.html")


# Student registration
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        full_name = request.form["full_name"].strip()
        roll_number = request.form["roll_number"].strip()
        department = request.form["department"].strip()
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        confirm_password = request.form["confirm_password"]

        # Validate required fields
        if not all([full_name, roll_number, department, email, password, confirm_password]):
            return render_template(
                "register.html",
                message="All fields are required!"
            )

        # Validate roll number (exactly 11 digits)
        if not roll_number.isdigit() or len(roll_number) != 11:
            return render_template(
                "register.html",
                message="Roll number must contain exactly 11 digits!"
            )

        # Validate full name
        if len(full_name) < 3:
            return render_template(
                "register.html",
                message="Full name must contain at least 3 characters!"
            )

        # Validate email format
        if "@" not in email or "." not in email.split("@")[-1]:
            return render_template(
                "register.html",
                message="Please enter a valid email address!"
            )

        if password != confirm_password:
            return render_template(
                "register.html",
                message="Passwords do not match!"
            )

        if len(password) < 8:
            return render_template(
                "register.html",
                message="Password must contain at least 8 characters!"
            )

        password_hash = generate_password_hash(password)

        connection = get_db_connection()

        try:
            connection.execute("""
                INSERT INTO students
                (full_name, roll_number, department, email, password_hash)
                VALUES (?, ?, ?, ?, ?)
            """, (
                full_name,
                roll_number,
                department,
                email,
                password_hash
            ))

            connection.commit()

            return render_template(
                "register.html",
                message="Registration successful! You can now log in."
            )

        except sqlite3.IntegrityError:
            return render_template(
                "register.html",
                message="Email or Roll Number already exists!"
            )

        finally:
            connection.close()

    return render_template("register.html")



# Student login
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        # Check failed login attempts
        if session.get("login_attempts", 0) >= 5:
            return render_template(
                "login.html",
                message="Too many failed attempts. Please restart your browser session."
            )

        email = request.form["email"].strip().lower()
        password = request.form["password"]

        connection = get_db_connection()

        student = connection.execute(
            "SELECT * FROM students WHERE email = ?",
            (email,)
        ).fetchone()

        connection.close()

        if student and check_password_hash(
            student["password_hash"], password
        ):
            logger.info(
                "Successful login | Email: %s",
                email
            )


            session.clear()
            session.pop("login_attempts", None)
            session["student_id"] = student["id"]
            session["student_name"] = student["full_name"]
            session["role"] = student["role"]

            return redirect(url_for("dashboard"))

        # Log failed login attempt
        logger.warning(
            "Failed login attempt | Email: %s",
            email
        )

        # Increase failed login attempts
        session["login_attempts"] = session.get("login_attempts", 0) + 1

        return render_template(
            "login.html",
            message=f"Invalid email or password! Attempt {session['login_attempts']} of 5."
        )

    return render_template("login.html")


# Student dashboard
@app.route("/dashboard")
def dashboard():

    # Check whether the student is logged in
    if "student_id" not in session:
        return redirect(url_for("login"))

    # Connect to database
    connection = get_db_connection()

    # Get the logged-in student's information
    student = connection.execute(
        "SELECT id, full_name, roll_number, department, email, role, created_at "
        "FROM students WHERE id = ?",
        (session["student_id"],)
    ).fetchone()

    connection.close()

    # If the logged-in user is an admin
    if student and student["role"] == "admin":
        return redirect(url_for("admin_dashboard"))

    # If the student record no longer exists
    if student is None:
        session.clear()
        return redirect(url_for("login"))

    return render_template(
        "dashboard.html",
        student=student
    )


# Edit Student Profile
@app.route("/edit-profile", methods=["GET", "POST"])
def edit_profile():

    # Check whether the student is logged in
    if "student_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") != "student":
        return "Access Denied!", 403

    student_id = session["student_id"]

    connection = get_db_connection()

    # Get current student details
    student = connection.execute(
        "SELECT id, full_name, roll_number, department, email "
        "FROM students WHERE id = ?",
        (student_id,)
    ).fetchone()

    if student is None:
        connection.close()
        session.clear()
        return redirect(url_for("login"))

    if request.method == "POST":

        full_name = request.form.get("full_name", "").strip()
        roll_number = request.form.get("roll_number", "").strip()
        department = request.form.get("department", "").strip()
        email = request.form.get("email", "").strip()

        if not all([full_name, roll_number, department, email]):
            connection.close()
            return "All fields are required.", 400
        # Validate email format
        if "@" not in email or "." not in email.split("@")[-1]:
            connection.close()
            return "Please enter a valid email address.", 400

        # Validate minimum name length
        if len(full_name) < 3:
            connection.close()
            return "Full name must contain at least 3 characters.", 400
        # Validate roll number
        if not roll_number.isdigit() or len(roll_number) != 11:
            connection.close()
            return "Roll number must contain exactly 11 digits.", 400

        try:
            connection.execute("""
                UPDATE students
                SET full_name = ?,
                    roll_number = ?,
                    department = ?,
                    email = ?
                WHERE id = ?
            """, (
                full_name,
                roll_number,
                department,
                email,
                student_id
            ))

            connection.commit()
            connection.close()

            return redirect(url_for("dashboard"))

        except sqlite3.IntegrityError:
            connection.close()
            return "Roll number or email already exists.", 400

    connection.close()

    return render_template(
        "edit_profile.html",
        student=student
    )




# Admin Dashboard with Search, Filter and Sorting
@app.route("/admin")
def admin_dashboard():

    # Check whether user is logged in
    if "student_id" not in session:
        return redirect(url_for("login"))

    # Check Admin role
    if session.get("role") != "admin":
        return "Access Denied!", 403

    # Get search text
    search = request.args.get("search", "").strip()

    # Get selected department
    department = request.args.get("department", "").strip()

    # Get selected sorting option
    sort = request.args.get("sort", "id")

    # Allowed sorting options
    sort_options = {
        "id": "id ASC",
        "name": "full_name ASC",
        "roll": "roll_number ASC",
        "newest": "created_at DESC",
        "oldest": "created_at ASC"
    }

    # Prevent invalid sorting options
    order_by = sort_options.get(sort, "id ASC")

    connection = get_db_connection()

    # Total registered accounts
    total_students = connection.execute(
        "SELECT COUNT(*) FROM students"
    ).fetchone()[0]

    # Get all departments for dropdown
    departments = connection.execute("""
        SELECT DISTINCT department
        FROM students
        ORDER BY department
    """).fetchall()

    # Build search and filter conditions
    conditions = []
    parameters = []

    # Search across student details
    if search:

        conditions.append("""
            (
                full_name LIKE ?
                OR roll_number LIKE ?
                OR department LIKE ?
                OR email LIKE ?
            )
        """)

        search_value = f"%{search}%"

        parameters.extend([
            search_value,
            search_value,
            search_value,
            search_value
        ])

    # Department filter
    if department:

        conditions.append("department = ?")
        parameters.append(department)

    # Build WHERE clause
    if conditions:
        where_clause = "WHERE " + " AND ".join(conditions)
    else:
        where_clause = ""

    # Fetch matching students
    query = f"""
        SELECT id, full_name, roll_number, department, email, created_at
        FROM students
        {where_clause}
        ORDER BY {order_by}
    """

    students = connection.execute(
        query,
        parameters
    ).fetchall()

    connection.close()

    return render_template(
        "admin_dashboard.html",
        students=students,
        total_students=total_students,
        search=search,
        department=department,
        departments=departments,
        sort=sort,
        matching_students=len(students)
    )


# Add a new student (Admin only)
@app.route("/admin/add-student", methods=["GET", "POST"])
def add_student():

    # Check login
    if "student_id" not in session:
        return redirect(url_for("login"))

    # Check admin role
    if session.get("role") != "admin":
        return "Access Denied!", 403

    if request.method == "POST":

        full_name = request.form["full_name"].strip()
        roll_number = request.form["roll_number"].strip()
        department = request.form["department"].strip()
        email = request.form["email"].strip().lower()
        password = request.form["password"]

        if len(password) < 8:
            return render_template(
                "add_student.html",
                message="Password must contain at least 8 characters!"
            )

        password_hash = generate_password_hash(password)

        connection = get_db_connection()

        try:
            connection.execute("""
                INSERT INTO students
                (full_name, roll_number, department, email, password_hash)
                VALUES (?, ?, ?, ?, ?)
            """, (
                full_name,
                roll_number,
                department,
                email,
                password_hash
            ))

            connection.commit()

            logger.info(
                "Admin activity | Admin ID: %s | Added student | Student Email: %s",
                session.get("student_id"),
                email
            )

            return redirect(url_for("admin_dashboard"))

        except sqlite3.IntegrityError:
            return render_template(
                "add_student.html",
                message="Email or Roll Number already exists!"
            )

        finally:
            connection.close()

    return render_template("add_student.html")

# Admin: Add Academic Results
@app.route("/admin/add-result", methods=["GET", "POST"])
def admin_add_result():

    # Check whether user is logged in
    if "student_id" not in session:
        return redirect(url_for("login"))

    # Check Admin role
    if session.get("role") != "admin":
        return "Access Denied!", 403

    # MAKAUT Grade Point Mapping
    grade_points = {
        "O": 10,
        "E": 9,
        "A": 8,
        "B": 7,
        "C": 6,
        "D": 5,
        "F": 2,
        "I": 2
    }

    connection = get_db_connection()

    # Get all registered students
    students = connection.execute("""
        SELECT id, full_name, roll_number
        FROM students
        WHERE role = 'student'
        ORDER BY full_name
    """).fetchall()

    error = None
    success = None

    if request.method == "POST":

        student_id = request.form.get("student_id")
        semester = request.form.get("semester")
        academic_year = request.form.get("academic_year", "").strip()
        subject_code = request.form.get("subject_code", "").strip().upper()
        subject_name = request.form.get("subject_name", "").strip()
        letter_grade = request.form.get("letter_grade", "").strip().upper()
        credits = request.form.get("credits")

        # Check required fields
        if not all([
            student_id,
            semester,
            academic_year,
            subject_code,
            subject_name,
            letter_grade,
            credits
        ]):
            error = "Please fill in all fields."

        elif letter_grade not in grade_points:
            error = "Invalid grade selected."

        else:
            try:
                semester = int(semester)
                credits = float(credits)
                student_id = int(student_id)

                if semester < 1 or semester > 8:
                    error = "Semester must be between 1 and 8."

                elif credits <= 0:
                    error = "Credits must be greater than 0."

                else:
                    # Calculate grade point
                    grade_point = grade_points[letter_grade]

                    # Calculate credit points
                    credit_points = grade_point * credits

                    # Insert result into database
                    connection.execute("""
                        INSERT INTO academic_results (
                            student_id,
                            semester,
                            academic_year,
                            subject_code,
                            subject_name,
                            letter_grade,
                            grade_point,
                            credits,
                            credit_points
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        student_id,
                        semester,
                        academic_year,
                        subject_code,
                        subject_name,
                        letter_grade,
                        grade_point,
                        credits,
                        credit_points
                    ))

                    connection.commit()

                    success = "Academic result added successfully!"

            except ValueError:
                error = "Semester, student ID and credits must be valid numbers."

            except sqlite3.IntegrityError:
                error = "This subject result already exists for this student and semester."

    connection.close()

    return render_template(
        "add_result.html",
        students=students,
        grade_points=grade_points,
        error=error,
        success=success
    )



# Admin: View a student's academic results
@app.route("/admin/student/<int:student_id>/results")
def admin_student_results(student_id):

    # Check whether user is logged in
    if "student_id" not in session:
        return redirect(url_for("login"))

    # Check Admin role
    if session.get("role") != "admin":
        return "Access Denied!", 403


    connection = get_db_connection()

    # Get student details
    student = connection.execute("""
        SELECT id, full_name, roll_number, department, email
        FROM students
        WHERE id = ? AND role = 'student'
    """, (student_id,)).fetchone()

    # Check whether student exists
    if student is None:
        connection.close()
        return "Student not found!", 404

    # Fetch all academic results
    results = connection.execute("""
        SELECT *
        FROM academic_results
        WHERE student_id = ?
        ORDER BY semester, subject_code
    """, (student_id,)).fetchall()

    # Calculate semester-wise SGPA
    semester_sgpas = connection.execute("""
        SELECT
            semester,
            academic_year,
            SUM(credits) AS total_credits,
            SUM(credit_points) AS total_credit_points,
            ROUND(
                SUM(credit_points) / SUM(credits), 2
            ) AS sgpa
        FROM academic_results
        WHERE student_id = ?
        GROUP BY semester, academic_year
        ORDER BY semester
    """, (student_id,)).fetchall()

    # Calculate year-wise YGPA
    yearly_sgpas = connection.execute("""
        SELECT
            academic_year,
            SUM(credits) AS total_credits,
            SUM(credit_points) AS total_credit_points,
            ROUND(
                SUM(credit_points) / SUM(credits), 2
            ) AS ygpa
        FROM academic_results
        WHERE student_id = ?
        GROUP BY academic_year
        ORDER BY academic_year
    """, (student_id,)).fetchall()

    # Calculate overall CGPA
    cgpa_result = connection.execute("""
        SELECT
            SUM(credits) AS total_credits,
            SUM(credit_points) AS total_credit_points
        FROM academic_results
        WHERE student_id = ?
    """, (student_id,)).fetchone()

    total_credits = cgpa_result["total_credits"] or 0
    total_credit_points = cgpa_result["total_credit_points"] or 0

    cgpa = None

    if total_credits > 0:
        cgpa = round(total_credit_points / total_credits, 2)

    connection.close()

    return render_template(
        "admin_student_results.html",
        student=student,
        results=results,
        semester_sgpas=semester_sgpas,
        yearly_sgpas=yearly_sgpas,
        cgpa=cgpa
    )


# Admin: Edit Academic Result
@app.route("/admin/edit-result/<int:result_id>", methods=["GET", "POST"])
def admin_edit_result(result_id):

    if "student_id" not in session:
        return redirect(url_for("login"))

    if session.get("role") != "admin":
        return "Access Denied!", 403

    grade_points = {
        "O": 10,
        "E": 9,
        "A": 8,
        "B": 7,
        "C": 6,
        "D": 5,
        "F": 2,
        "I": 2
    }

    connection = get_db_connection()

    result = connection.execute("""
        SELECT *
        FROM academic_results
        WHERE id = ?
    """, (result_id,)).fetchone()

    if result is None:
        connection.close()
        return "Academic result not found!", 404

    if request.method == "POST":

        try:
            semester = int(request.form.get("semester"))
            academic_year = request.form.get("academic_year", "").strip()
            subject_code = request.form.get("subject_code", "").strip().upper()
            subject_name = request.form.get("subject_name", "").strip()
            credits = float(request.form.get("credits"))
            letter_grade = request.form.get("letter_grade", "").strip().upper()

            if not all([academic_year, subject_code, subject_name]):
                return "Please fill in all fields.", 400

            if semester < 1 or semester > 8:
                return "Semester must be between 1 and 8.", 400

            if credits <= 0:
                return "Credits must be greater than 0.", 400

            if letter_grade not in grade_points:
                return "Invalid grade selected.", 400

            grade_point = grade_points[letter_grade]
            credit_points = grade_point * credits

            connection.execute("""
                UPDATE academic_results
                SET semester = ?,
                    academic_year = ?,
                    subject_code = ?,
                    subject_name = ?,
                    letter_grade = ?,
                    grade_point = ?,
                    credits = ?,
                    credit_points = ?
                WHERE id = ?
            """, (
                semester,
                academic_year,
                subject_code,
                subject_name,
                letter_grade,
                grade_point,
                credits,
                credit_points,
                result_id
            ))

            connection.commit()

            student_id = result["student_id"]
            connection.close()

            return redirect(url_for(
                "admin_student_results",
                student_id=student_id
            ))

        except ValueError:
            connection.close()
            return "Invalid semester or credits value.", 400

        except sqlite3.IntegrityError:
            connection.close()
            return "This subject result already exists.", 400

    connection.close()

    return render_template(
        "edit_result.html",
        result=result
    )

# Admin: Delete Academic Result
@app.route("/admin/delete-result/<int:result_id>", methods=["POST"])
def admin_delete_result(result_id):

    # Check whether user is logged in
    if "student_id" not in session:
        return redirect(url_for("login"))

    # Check Admin role
    if session.get("role") != "admin":
        return "Access Denied!", 403

    connection = get_db_connection()

    # Find the result
    result = connection.execute("""
        SELECT id, student_id
        FROM academic_results
        WHERE id = ?
    """, (result_id,)).fetchone()

    if result is None:
        connection.close()
        return "Academic result not found!", 404

    student_id = result["student_id"]

    # Delete the result
    connection.execute("""
        DELETE FROM academic_results
        WHERE id = ?
    """, (result_id,))

    connection.commit()
    connection.close()

    return redirect(url_for(
        "admin_student_results",
        student_id=student_id
    ))
# Edit student details (Admin only)
@app.route("/admin/edit-student/<int:student_id>", methods=["GET", "POST"])
def edit_student(student_id):

    # Check login
    if "student_id" not in session:
        return redirect(url_for("login"))

    # Check admin role
    if session.get("role") != "admin":
        return "Access Denied!", 403

    connection = get_db_connection()

    # Find the student
    student = connection.execute(
        """
        SELECT id, full_name, roll_number, department, email
        FROM students
        WHERE id = ?
        """,
        (student_id,)
    ).fetchone()

    if student is None:
        connection.close()
        return "Student not found!", 404

    if request.method == "POST":

        full_name = request.form["full_name"].strip()
        roll_number = request.form["roll_number"].strip()
        department = request.form["department"].strip()
        email = request.form["email"].strip().lower()

        try:
            connection.execute(
                """
                UPDATE students
                SET full_name = ?,
                    roll_number = ?,
                    department = ?,
                    email = ?
                WHERE id = ?
                """,
                (
                    full_name,
                    roll_number,
                    department,
                    email,
                    student_id
                )
            )

            connection.commit()
            logger.info(
                "Admin activity | Admin ID: %s | Updated student ID: %s",
                session.get("student_id"),
                student_id
            )
            connection.close()

            return redirect(url_for("admin_dashboard"))

        except sqlite3.IntegrityError:
            connection.close()

            return render_template(
                "edit_student.html",
                student=student,
                message="Email or Roll Number already exists!"
            )

    connection.close()

    return render_template(
        "edit_student.html",
        student=student
    )

# Delete student (Admin only)
@app.route("/admin/delete-student/<int:student_id>", methods=["POST"])
def delete_student(student_id):

    # Check login
    if "student_id" not in session:
        return redirect(url_for("login"))

    # Check admin role
    if session.get("role") != "admin":
        return "Access Denied!", 403

    connection = get_db_connection()

    # Find the account
    student = connection.execute(
        "SELECT id, role FROM students WHERE id = ?",
        (student_id,)
    ).fetchone()

    if student is None:
        connection.close()
        return "Student not found!", 404

    # Prevent deleting administrator accounts
    if student["role"] == "admin":
        connection.close()
        return "Administrators cannot be deleted through this page!", 403

    # Delete the student
    connection.execute(
        "DELETE FROM students WHERE id = ?",
        (student_id,)
    )

    connection.commit()
    logger.warning(
        "Admin activity | Admin ID: %s | Deleted student ID: %s",
        session.get("student_id"),
        student_id
    )
    connection.close()

    return redirect(url_for("admin_dashboard"))



@app.route("/logout", methods=["POST"])
def logout():
    logger.info(
        "User logout | Student ID: %s | Role: %s",
        session.get("student_id"),
        session.get("role")
    )

    session.clear()
    return redirect(url_for("login"))



@app.after_request
def prevent_sensitive_page_caching(response):

    response.headers["Cache-Control"] = (
        "no-store, no-cache, must-revalidate, private"
    )

    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"

    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["Referrer-Policy"] = (
        "strict-origin-when-cross-origin"
    )

    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    return response


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
