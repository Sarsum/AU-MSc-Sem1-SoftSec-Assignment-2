# Student University Portal

A complete web application for managing university courses, students, and teachers. Built with Python Flask, SQLite, and server-rendered HTML templates.

## Features

### User Roles

- **Administrator**: Creates teacher accounts, views all teachers and students
- **Student**: Registers themselves, browses courses, enrolls in courses, submits assignments, downloads materials and submissions
- **Teacher**: Creates courses, uploads course materials, views student submissions, grades submissions

### Key Features

- Automatic database initialization on first start
- Secure password handling with Werkzeug
- File upload/download functionality
- Course browsing and search
- Assignment submission system
- Grade management for teachers
- Session-based authentication

## Installation

### Prerequisites

- Python 3.8 or higher
- pip (Python package manager)

### Step-by-Step Installation

1. **Clone or navigate to the project directory**
   ```bash
   cd /home/atlas/Documents/University-git/AU-MSc-Sem1-SoftSec-Assignment-2/local/python/stage1
   ```

2. **Create a virtual environment (recommended)**
   ```bash
   python3 -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Run the application**
   ```bash
   python app.py
   ```

## Accessing the Application

The application will be available at `http://localhost:5000`

### Initial Administrator Account

When you first run the application, an administrator account is automatically created:

- **Username**: `admin`
- **Password**: `admin123`

**Note**: This account is only created on the first start. If you restart the application, the admin account will remain in the database.

### Logging In as Administrator

1. Open your browser and navigate to `http://localhost:5000`
2. Click on "Login" in the navigation menu
3. Enter username: `admin`
4. Enter password: `admin123`
5. Click "Login"

You will be redirected to the home page where you can access administrator features like creating teacher accounts.

## Creating Teacher Accounts

As an administrator, you can create teacher accounts through the web interface:

1. Login as administrator
2. Navigate to "Create Teacher Account" in the navigation menu
3. Fill in the required fields:
   - Full Name
   - Email
   - Username
   - Password
4. Click "Create Teacher Account"

The new teacher account will be created and can then login with their credentials.

## Student Registration

Students can register themselves through the web interface:

1. Navigate to "Register" from the home page
2. Fill in the required fields:
   - Full Name
   - Email
   - Username
   - Password
3. Click "Register"

After registration, students will be redirected to the login page.

## Using the Application

### For Students

1. **Browse Courses**: Navigate to "Courses" to see all available courses
2. **Search Courses**: Use the search feature to find courses by title or description
3. **Enroll in Course**: Click "Enroll in Course" button on a course detail page
4. **View Materials**: Go to "Materials" tab for each course to download course materials
5. **Submit Assignments**: Navigate to "Submissions" and upload assignment files
6. **View Grades**: Check your submission history with grades and feedback

### For Teachers

1. **Create Course**: Click "Create Course" to add a new course
2. **Upload Materials**: Go to "My Courses", select a course, and click "Materials" to upload files
3. **View Submissions**: Navigate to "Student Submissions" for each course
4. **Grade Submissions**: Click "Grade" button on any submission, enter grade (0-100) and feedback

### For Administrators

1. **Create Teachers**: Use the "Create Teacher Account" feature
2. **View All Teachers**: Navigate to "Teachers" to see all teacher accounts

## File Structure

```
stage1/
├── app.py                 # Main Flask application
├── models.py             # Database models
├── requirements.txt      # Python dependencies
├── README.md            # This file
├── uploads/             # Uploaded files storage
│   ├── materials/       # Course materials
│   └── submissions/     # Assignment submissions
└── templates/           # HTML templates
    ├── base.html        # Base template
    ├── index.html       # Home page
    ├── login.html       # Login page
    ├── register.html    # Registration page
    ├── admin_create_teacher.html
    ├── admin_teachers.html
    ├── courses.html     # Browse courses
    ├── course_detail.html
    ├── course_search.html
    ├── dashboard.html   # User dashboard
    ├── course_materials.html
    ├── teacher_course_materials.html
    ├── submissions.html
    ├── teacher_submissions.html
    ├── submit_assignment.html
    └── error.html       # Error page
```

## Database Schema

The application uses SQLite with the following tables:

- **users**: User accounts (administrator, student, teacher)
- **courses**: Course information
- **course_materials**: Uploaded course materials
- **enrollments**: Student-course enrollments
- **submissions**: Assignment submissions

All tables are automatically created on first application start.

## Supported File Formats

The application supports the following file types:

- Documents: PDF, DOC, DOCX, TXT
- Archives: ZIP
- Images: JPG, PNG, GIF

## Configuration

The main configuration is in `app.py`:

- **Secret Key**: Set a secure secret key for production
- **Database URI**: SQLite database location
- **Upload Folder**: Directory for storing uploaded files
- **Allowed Extensions**: File type restrictions

## Troubleshooting

### Port Already in Use

If port 5000 is already in use, modify the port in `app.py`:

```python
app.run(debug=True, host='0.0.0.0', port=5001)
```

### Database Issues

If you encounter database errors, delete the `university_portal.db` file and restart the application. The database will be recreated.

### Upload Issues

Ensure the `uploads/` directory has write permissions.

## Security Notes

- Passwords are hashed using Werkzeug's secure password hashing
- File uploads are stored on the server (not cloud storage)
- Session-based authentication is used
- For production deployment, configure a proper secret key and consider additional security measures

## License

This project is for educational purposes as part of AU MSc Sem1 SoftSec Assignment 2.
