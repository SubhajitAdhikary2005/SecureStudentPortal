
import sqlite3

DATABASE = "instance/student_portal.db"

email = input("Enter the registered email to make Admin: ")
email = email.strip().lower()

connection = sqlite3.connect(DATABASE)
cursor = connection.cursor()

cursor.execute(
    "SELECT id, full_name, role FROM students WHERE email = ?",
    (email,)
)

student = cursor.fetchone()

if student is None:
    print("No account found with this email.")
else:
    cursor.execute(
        "UPDATE students SET role = ? WHERE email = ?",
        ("admin", email)
    )

    connection.commit()

    print("Admin access granted successfully!")
    print("Name:", student[1])
    print("Previous role:", student[2])

connection.close()
