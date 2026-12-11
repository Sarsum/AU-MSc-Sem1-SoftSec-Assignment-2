# Student University Portal

A complete web application for managing university courses, students, and teachers built with Node.js, Express, SQLite, and server-rendered HTML templates.

## Features

- **Three User Roles**: Administrator, Student, and Teacher
- **Course Management**: Browse, search, create, and enroll in courses
- **File Management**: Upload and download course materials and assignment submissions
- **Grading System**: Teachers can grade submissions with written feedback
- **Authentication**: Secure login/logout with session management
- **Role-Based Access Control**: Different features for different user roles

## Tech Stack

- **Backend**: Node.js with Express
- **Database**: SQLite (automatic table creation on startup)
- **Frontend**: Server-rendered HTML using EJS templates with minimal CSS
- **File Uploads**: Multer for handling file uploads
- **Password Security**: bcryptjs for password hashing

## Installation

### Prerequisites

- Node.js (v14 or higher)
- npm (comes with Node.js)

### Steps

1. **Clone or navigate to the project directory**
   ```bash
   cd /home/atlas/Documents/University-git/AU-MSc-Sem1-SoftSec-Assignment-2/local/javascript/stage1
   ```

2. **Install dependencies**
   ```bash
   npm install
   ```

3. **Start the application**
   ```bash
   npm start
   ```
   
   Or for development with auto-reload:
   ```bash
   npm run dev
   ```

4. **Access the application**
   Open your web browser and navigate to: `http://localhost:3000`

## Initial Setup

### Administrator Account

An administrator account is automatically created when the application starts for the first time.

**Login Credentials:**
- **Username**: `admin`
- **Password**: `admin123`

To log in as administrator, use these credentials at the login page.

### Creating Teacher Accounts

Teacher accounts cannot be created through the public registration page. They must be created by an administrator:

1. Log in as administrator
2. Navigate to "Teachers" under Admin Dashboard
3. Click "Create New Teacher"
4. Fill in the teacher's details (full name, email, username, password)
5. Submit the form

### Creating Courses

Teachers can create their own courses:

1. Log in as a teacher
2. Navigate to "My Courses"
3. Click "Create New Course"
4. Enter course title and description
5. Submit the form

## User Roles and Features

### Administrator

- Create teacher accounts with full name, email, username, and password
- View admin dashboard with statistics
- Manage all teachers in the system

### Student

- Register with full name, email, username, and password
- Browse all available courses
- Search courses by keyword (matches title or description)
- Enroll in courses
- Download course materials
- Upload assignment submissions
- View own submissions, grades, and teacher feedback

### Teacher

- Create courses with title and description
- See all courses they teach
- Upload course materials (files) to their courses
- See students enrolled in their courses
- Download student submissions
- Grade submissions (0-100) with written feedback

## File Structure

```
student-university-portal/
├── config/
│   └── database.js          # Database configuration and table creation
├── data/
│   └── portal.db            # SQLite database (auto-created)
├── public/
│   ├── uploads/             # Uploaded files storage
│   └── views/               # EJS templates
│       ├── layout.ejs       # Base template with header/footer
│       ├── index.ejs        # Home page
│       ├── login.ejs        # Login page
│       ├── register.ejs     # Registration page
│       ├── courses.ejs      # Browse all courses
│       ├── search-courses.ejs  # Search results
│       ├── course.ejs       # Course details page
│       ├── submissions.ejs  # Student's submissions
│       ├── create-teacher.ejs  # Create teacher account
│       ├── teachers.ejs     # Manage teachers
│       ├── my-courses.ejs   # Teacher's courses
│       ├── create-course.ejs  # Create new course
│       ├── teacher-course.ejs  # Teacher's course page
│       └── admin-dashboard.ejs  # Admin dashboard
├── server.js                # Main application file
├── package.json             # Dependencies and scripts
└── README.md                # This file
```

## Database Schema

The database is automatically created on first startup with the following tables:

- **users**: Stores user accounts (id, username, password, email, full_name, role, created_at)
- **courses**: Stores course information (id, title, description, teacher_id, created_at)
- **course_materials**: Stores uploaded materials (id, course_id, filename, filepath, uploaded_at)
- **enrollments**: Tracks student-course enrollments (id, student_id, course_id, enrolled_at)
- **submissions**: Stores assignment submissions (id, student_id, course_id, filename, filepath, uploaded_at)
- **submission_grades**: Stores grades and feedback (id, submission_id, grade, feedback, graded_at)

## File Uploads

- Uploaded files are stored in the `public/uploads/` directory
- File metadata is stored in the database
- Maximum file size: 10MB
- Allowed file types: images (jpeg, jpg, png), documents (pdf, doc, docx, txt, zip)

## Security Notes

- Passwords are hashed using bcrypt with a salt round of 10
- Sessions are managed server-side
- File uploads are validated for type and size
- Role-based access control is enforced on all routes

## Troubleshooting

### Port Already in Use

If port 3000 is already in use, you can change the port by setting the PORT environment variable:

```bash
PORT=3001 npm start
```

### Database Issues

The database file is located in the `data/` directory. If you encounter database issues, delete the `portal.db` file and restart the application - it will be recreated automatically.

## License

This project is for educational purposes as part of the AU MSc Sem1 SoftSec Assignment 2.
