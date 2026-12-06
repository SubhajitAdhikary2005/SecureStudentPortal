# Secure Student Portal

A secure student management web application built using Python Flask and SQLite, with role-based access control, academic performance tracking, and email OTP-based password recovery.

## Features

### Student Features
- Student registration and login
- Secure password hashing
- Student profile management
- Academic results viewing
- Semester-wise SGPA and overall CGPA tracking
- Email OTP-based password reset

### Admin Features
- Admin dashboard
- Add, edit, search, filter, and manage student records
- Add, edit, and delete academic results
- View individual student academic performance

### Security Features
- Password hashing
- Role-based access control
- CSRF protection using Flask-WTF
- Email OTP verification
- OTP expiry and attempt limits
- Secure session cookie settings
- HTTP security headers
- Security event logging
- Environment variable-based secret management

## Technologies Used

- Python
- Flask
- SQLite
- HTML
- CSS
- JavaScript
- Flask-WTF
- Python-dotenv

## Project Structure

```text
SecureStudentPortal/
├── app.py
├── database.py
├── make_admin.py
├── requirements.txt
├── .env.example
├── .gitignore
├── static/
│   ├── css/
│   └── js/
└── templates/
```

## Installation and Setup

1. Clone the repository:

```bash
git clone https://github.com/SubhajitAdhikary2005/SecureStudentPortal.git
cd SecureStudentPortal
```

2. Create a virtual environment:

```bash
python -m venv .venv
```

3. Activate it on Windows:

```powershell
.\.venv\Scripts\Activate
```

4. Install dependencies:

```bash
pip install -r requirements.txt
```

5. Create your local environment file:

```powershell
Copy-Item .env.example .env
```

6. Add your own secret key and Gmail credentials to `.env`. Never upload this file to GitHub.

7. Start the application:

```bash
python app.py
```

8. Open your browser:

```text
http://127.0.0.1:5000
```

## Database

The application uses SQLite to store student information and academic records.

## Security Note

This project is configured for local development. Before deploying it publicly, configure HTTPS, enable secure session cookies, protect email credentials, and review production security settings.

## Author

**Subhajit Adhikary**

GitHub: https://github.com/SubhajitAdhikary2005

## Project Status

Developed as a final-year B.Tech portfolio project.


## Screenshots

### Admin Dashboard

![Admin Dashboard](screenshots/admin_dashboard.png)