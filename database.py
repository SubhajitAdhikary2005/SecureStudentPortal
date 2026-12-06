import sqlite3
import os


# Create the database folder if it doesn't exist
os.makedirs("instance", exist_ok=True)


# Database file location
DATABASE = "instance/student_portal.db"


def create_database():

    connection = sqlite3.connect(DATABASE)

    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            roll_number TEXT UNIQUE NOT NULL,
            department TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'student',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
        # Academic Results Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS academic_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            semester INTEGER NOT NULL,
            academic_year TEXT NOT NULL,
            subject_code TEXT NOT NULL,
            subject_name TEXT NOT NULL,
            letter_grade TEXT NOT NULL,
            grade_point REAL NOT NULL,
            credits REAL NOT NULL,
            credit_points REAL NOT NULL,

            FOREIGN KEY (student_id) REFERENCES students(id),

            UNIQUE (student_id, semester, subject_code),

            CHECK (semester BETWEEN 1 AND 8),
            CHECK (grade_point BETWEEN 2 AND 10),
            CHECK (credits > 0),
            CHECK (credit_points >= 0)
        )
    """)
        # Password Reset OTP Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS password_reset_otps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            otp_hash TEXT NOT NULL,
            expires_at TIMESTAMP NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    connection.commit()

    connection.close()

    print("Database created successfully!")
    print("Students table created successfully!")


if __name__ == "__main__":
    create_database()