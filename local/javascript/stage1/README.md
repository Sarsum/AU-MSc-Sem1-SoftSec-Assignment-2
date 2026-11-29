# Student University Portal

A complete web application for managing students, teachers, and courses in a university setting. Built with Node.js, Express, SQLite, and EJS templates.

## Features

### User Roles

- **Administrator**: Manages teacher accounts and oversees the portal
- **Student**: Browses courses, enrolls, downloads materials, submits assignments, views grades
- **Teacher**: Creates courses, uploads materials, views student submissions, grades assignments

### Key Features

- User registration (students only)
- Secure login with password hashing
- Course browsing and search functionality
- Course enrollment system
- File upload for course materials and assignment submissions
- Grade management and feedback system
- Role-based access control

## Installation

1. **Prerequisites**: Node.js (v14 or higher)

2. **Install dependencies**:
   ```bash
   npm install
   ```

3. **Create the uploads directory** (if it doesn't exist):
   ```bash
   mkdir -p uploads/materials uploads/submissions
   ```

## Running the Application

Start the application:
```bash
npm start
```

The application will run on `http://localhost:3000`

## Initial Setup

### Administrator Account

An administrator account is created automatically when the application starts for the first time.

**Login Credentials:**
- Username: `admin`
- Email: `admin@university.edu`
- Password: (any password you choose)

### Creating Teacher Accounts

Teacher accounts cannot be created through public registration. They must be created by the administrator through the Teachers page:

1. Login as administrator
2. Navigate to the "Teachers" link in the navigation menu
3. Fill in the form with teacher details (username, email, password, full name)
4. Click "Create Teacher Account"

### Student Registration

Students can register themselves:

1. Click "Register Now" on the landing page
2. Fill in the registration form (full name, username, email, password)
3. Click "Register"
4. Login with your credentials

## Database

The application uses SQLite for data storage. The database schema is automatically created on first start from `schema.sql`.

## File Storage

Uploaded files are stored in the `uploads/` directory:
- Course materials: `uploads/materials/{course_id}/`
- Assignment submissions: `uploads/submissions/{course_id}/`

## Project Structure

```
student-university-portal/
├── server.js          # Main application file
├── schema.sql         # Database schema
├── package.json       # Dependencies and scripts
├── database.db        # SQLite database (created on first run)
├── uploads/           # Uploaded files directory
│   ├── materials/     # Course materials
│   └── submissions/   # Assignment submissions
├── views/             # EJS template files
│   ├── layout.ejs    # Main layout template
│   ├── index.ejs     # Landing page
│   ├── login.ejs     # Login page
│   ├── register.ejs  # Registration page
│   ├── dashboard.ejs # Dashboard
│   ├── courses.ejs   # Browse courses
│   ├── course_detail.ejs
│   ├── course_materials.ejs
│   ├── my_submissions.ejs
│   ├── create_course.ejs
│   ├── my_courses.ejs
│   ├── submissions.ejs
│   ├── teachers.ejs
│   └── students.ejs
└── public/            # Static files (CSS, JS)
```

## License

MIT License
