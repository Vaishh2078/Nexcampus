import os
from datetime import datetime, timedelta, timezone

import mysql.connector
from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr
from jose import jwt, JWTError
from pwdlib import PasswordHash

# ---------------- DATABASE ----------------

DB_CONFIG = {
    "host": "localhost",
    "user": "root",
    "password": os.getenv("MYSQL_PASSWORD", ""),
    "database": "nexcampus"
}

def get_db():
    return mysql.connector.connect(**DB_CONFIG)

def create_tables():
    db = get_db()
    cursor = db.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS students (
            id INT AUTO_INCREMENT PRIMARY KEY,
            name VARCHAR(100) NOT NULL,
            email VARCHAR(150) UNIQUE NOT NULL,
            password VARCHAR(255) NOT NULL,
            department VARCHAR(100) NOT NULL,
            role VARCHAR(20) DEFAULT 'student'
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS announcements (
            id INT AUTO_INCREMENT PRIMARY KEY,
            title VARCHAR(200) NOT NULL,
            content TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS canteen_issues (
            id INT AUTO_INCREMENT PRIMARY KEY,
            student_id INT NOT NULL,
            title VARCHAR(200) NOT NULL,
            description TEXT NOT NULL,
            status VARCHAR(30) DEFAULT 'Pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            assigned_staff_id INT NULL,
            resolution_remarks TEXT NULL,
            FOREIGN KEY (student_id) REFERENCES students(id)
        )
    """)

    # Add new columns safely if an older table already exists.
    cursor.execute("SHOW COLUMNS FROM canteen_issues")
    columns = {row[0] for row in cursor.fetchall()}

    if "assigned_staff_id" not in columns:
        cursor.execute(
            "ALTER TABLE canteen_issues ADD COLUMN assigned_staff_id INT NULL"
        )

    if "resolution_remarks" not in columns:
        cursor.execute(
            "ALTER TABLE canteen_issues ADD COLUMN resolution_remarks TEXT NULL"
        )

    db.commit()
    cursor.close()
    db.close()


# ---------------- AUTHENTICATION ----------------

SECRET_KEY = os.getenv("JWT_SECRET_KEY")

if not SECRET_KEY:
    raise RuntimeError("Set JWT_SECRET_KEY before starting the backend.")

ALGORITHM = "HS256"
password_hash = PasswordHash.recommended()
oauth2_scheme = HTTPBearer()

def create_token(user_id):
    expiry = datetime.now(timezone.utc) + timedelta(hours=12)
    return jwt.encode(
        {"sub": str(user_id), "exp": expiry},
        SECRET_KEY,
        algorithm=ALGORITHM
    )

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(oauth2_scheme)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id = int(payload["sub"])
    except (JWTError, ValueError, KeyError):
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    db = get_db()
    cursor = db.cursor(dictionary=True)

    try:
        cursor.execute("SELECT * FROM students WHERE id=%s", (user_id,))
        user = cursor.fetchone()
    finally:
        cursor.close()
        db.close()

    if not user:
        raise HTTPException(status_code=401, detail="Account not found")

    return user

def require_role(*allowed_roles):
    def checker(user=Depends(get_current_user)):
        if user["role"] not in allowed_roles:
            raise HTTPException(status_code=403, detail="You do not have permission")
        return user
    return checker

def authenticate(data, required_role):
    db = get_db()
    cursor = db.cursor(dictionary=True)

    try:
        cursor.execute(
            "SELECT * FROM students WHERE email=%s",
            (data.email,)
        )
        user = cursor.fetchone()

        if not user or not password_hash.verify(
            data.password, user["password"]
        ):
            raise HTTPException(
                status_code=401,
                detail="Incorrect email or password"
            )

        if user["role"] != required_role:
            raise HTTPException(
                status_code=403,
                detail="This account cannot use this login portal"
            )

        return {
            "access_token": create_token(user["id"]),
            "token_type": "bearer",
            "role": user["role"],
            "name": user["name"]
        }
    finally:
        cursor.close()
        db.close()


# ---------------- REQUEST MODELS ----------------

class RegisterModel(BaseModel):
    name: str
    email: EmailStr
    password: str
    department: str

class LoginModel(BaseModel):
    email: EmailStr
    password: str

class AnnouncementModel(BaseModel):
    title: str
    content: str

class IssueModel(BaseModel):
    title: str
    description: str

class StatusModel(BaseModel):
    status: str
    resolution_remarks: str | None = None

class AssignModel(BaseModel):
    staff_id: int


# ---------------- FASTAPI ----------------

app = FastAPI(title="NexCampus API", version="2.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.on_event("startup")
def startup():
    create_tables()


# ---------------- GENERAL ----------------

@app.get("/")
def home():
    return {
        "message": "Welcome to NexCampus!",
        "status": "Backend is running"
    }

@app.get("/health")
def health():
    return {"status": "healthy"}


# ---------------- REGISTRATION ----------------

@app.post("/auth/register")
def register(data: RegisterModel):
    if len(data.password) < 8:
        raise HTTPException(
            status_code=400,
            detail="Password must contain at least 8 characters"
        )

    db = get_db()
    cursor = db.cursor()

    try:
        hashed = password_hash.hash(data.password)

        # Public registration always creates a student.
        cursor.execute("""
            INSERT INTO students (name, email, password, department, role)
            VALUES (%s, %s, %s, %s, 'student')
        """, (
            data.name,
            data.email,
            hashed,
            data.department
        ))

        db.commit()
        return {"message": "Student registration successful"}

    except mysql.connector.IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Email already registered")

    finally:
        cursor.close()
        db.close()


# ---------------- THREE LOGIN PORTALS ----------------

@app.post("/auth/student/login")
def student_login(data: LoginModel):
    return authenticate(data, "student")

@app.post("/auth/admin/login")
def admin_login(data: LoginModel):
    return authenticate(data, "admin")

@app.post("/auth/canteen/login")
def canteen_login(data: LoginModel):
    return authenticate(data, "canteen_staff")

# Backward compatibility with the old login endpoint.
@app.post("/auth/login")
def old_login(data: LoginModel):
    db = get_db()
    cursor = db.cursor(dictionary=True)

    try:
        cursor.execute("SELECT * FROM students WHERE email=%s", (data.email,))
        user = cursor.fetchone()

        if not user or not password_hash.verify(
            data.password, user["password"]
        ):
            raise HTTPException(status_code=401, detail="Incorrect email or password")

        return {
            "access_token": create_token(user["id"]),
            "token_type": "bearer",
            "role": user["role"],
            "name": user["name"]
        }
    finally:
        cursor.close()
        db.close()


# ---------------- PROFILE ----------------

@app.get("/students/me")
def my_profile(user=Depends(get_current_user)):
    return {
        "id": user["id"],
        "name": user["name"],
        "email": user["email"],
        "department": user["department"],
        "role": user["role"]
    }


# ---------------- ANNOUNCEMENTS ----------------

@app.get("/announcements")
def get_announcements():
    db = get_db()
    cursor = db.cursor(dictionary=True)

    try:
        cursor.execute(
            "SELECT * FROM announcements ORDER BY created_at DESC"
        )
        return cursor.fetchall()
    finally:
        cursor.close()
        db.close()

@app.post("/announcements")
def add_announcement(
    data: AnnouncementModel,
    user=Depends(require_role("admin"))
):
    db = get_db()
    cursor = db.cursor()

    try:
        cursor.execute(
            "INSERT INTO announcements (title, content) VALUES (%s, %s)",
            (data.title, data.content)
        )
        db.commit()
        return {"message": "Announcement published successfully"}
    finally:
        cursor.close()
        db.close()


# ---------------- STUDENT COMPLAINTS ----------------

@app.post("/canteen/issues")
def submit_issue(
    data: IssueModel,
    user=Depends(require_role("student"))
):
    db = get_db()
    cursor = db.cursor()

    try:
        cursor.execute("""
            INSERT INTO canteen_issues (student_id, title, description)
            VALUES (%s, %s, %s)
        """, (user["id"], data.title, data.description))

        db.commit()
        return {"message": "Complaint submitted successfully"}
    finally:
        cursor.close()
        db.close()

@app.get("/canteen/issues/my")
def my_issues(user=Depends(require_role("student"))):
    db = get_db()
    cursor = db.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT * FROM canteen_issues
            WHERE student_id=%s
            ORDER BY created_at DESC
        """, (user["id"],))

        return cursor.fetchall()
    finally:
        cursor.close()
        db.close()


# ---------------- ADMIN: STAFF MANAGEMENT ----------------

@app.post("/admin/staff")
def create_staff(
    data: RegisterModel,
    admin=Depends(require_role("admin"))
):
    if len(data.password) < 8:
        raise HTTPException(status_code=400, detail="Password must contain at least 8 characters")

    db = get_db()
    cursor = db.cursor()

    try:
        hashed = password_hash.hash(data.password)

        cursor.execute("""
            INSERT INTO students (name, email, password, department, role)
            VALUES (%s, %s, %s, %s, 'canteen_staff')
        """, (data.name, data.email, hashed, data.department))

        db.commit()
        return {"message": "Canteen staff account created"}
    except mysql.connector.IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Email already registered")
    finally:
        cursor.close()
        db.close()

@app.get("/admin/staff")
def list_staff(admin=Depends(require_role("admin"))):
    db = get_db()
    cursor = db.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT id, name, email, department
            FROM students
            WHERE role='canteen_staff'
            ORDER BY name
        """)
        return cursor.fetchall()
    finally:
        cursor.close()
        db.close()


# ---------------- ADMIN: ALL COMPLAINTS ----------------

@app.get("/admin/canteen/issues")
def admin_all_issues(admin=Depends(require_role("admin"))):
    db = get_db()
    cursor = db.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT c.*, s.name AS student_name, s.email AS student_email,
                   staff.name AS staff_name
            FROM canteen_issues c
            JOIN students s ON c.student_id=s.id
            LEFT JOIN students staff ON c.assigned_staff_id=staff.id
            ORDER BY c.created_at DESC
        """)
        return cursor.fetchall()
    finally:
        cursor.close()
        db.close()


# ---------------- ADMIN: ASSIGN COMPLAINT ----------------

@app.patch("/admin/canteen/issues/{issue_id}/assign")
def assign_issue(
    issue_id: int,
    data: AssignModel,
    admin=Depends(require_role("admin"))
):
    db = get_db()
    cursor = db.cursor()

    try:
        cursor.execute(
            "SELECT id FROM students WHERE id=%s AND role='canteen_staff'",
            (data.staff_id,)
        )

        if not cursor.fetchone():
            raise HTTPException(status_code=404, detail="Canteen staff account not found")

        cursor.execute(
            "SELECT id FROM canteen_issues WHERE id=%s",
            (issue_id,)
        )

        if not cursor.fetchone():
            raise HTTPException(status_code=404, detail="Complaint not found")

        cursor.execute("""
            UPDATE canteen_issues
            SET assigned_staff_id=%s
            WHERE id=%s
        """, (data.staff_id, issue_id))

        db.commit()
        return {"message": "Complaint assigned successfully"}
    finally:
        cursor.close()
        db.close()


# ---------------- ADMIN: UPDATE COMPLAINT ----------------

@app.patch("/admin/canteen/issues/{issue_id}")
def admin_update_issue(
    issue_id: int,
    data: StatusModel,
    admin=Depends(require_role("admin"))
):
    if data.status not in ["Pending", "In Progress", "Resolved"]:
        raise HTTPException(status_code=400, detail="Invalid status")

    db = get_db()
    cursor = db.cursor()

    try:
        cursor.execute("""
            UPDATE canteen_issues
            SET status=%s, resolution_remarks=%s
            WHERE id=%s
        """, (data.status, data.resolution_remarks, issue_id))

        if cursor.rowcount == 0:
            cursor.execute("SELECT id FROM canteen_issues WHERE id=%s", (issue_id,))
            if not cursor.fetchone():
                raise HTTPException(status_code=404, detail="Complaint not found")

        db.commit()
        return {"message": "Complaint updated successfully"}
    finally:
        cursor.close()
        db.close()


# ---------------- CANTEEN STAFF: VIEW ALL ----------------

@app.get("/canteen/issues/all")
def staff_all_issues(staff=Depends(require_role("canteen_staff"))):
    db = get_db()
    cursor = db.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT c.*, s.name AS student_name, s.email AS student_email,
                   assigned.name AS staff_name
            FROM canteen_issues c
            JOIN students s ON c.student_id=s.id
            LEFT JOIN students assigned ON c.assigned_staff_id=assigned.id
            ORDER BY c.created_at DESC
        """)
        return cursor.fetchall()
    finally:
        cursor.close()
        db.close()


# ---------------- CANTEEN STAFF: ASSIGNED ONLY ----------------

@app.get("/canteen/issues/assigned")
def staff_assigned_issues(staff=Depends(require_role("canteen_staff"))):
    db = get_db()
    cursor = db.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT c.*, s.name AS student_name, s.email AS student_email
            FROM canteen_issues c
            JOIN students s ON c.student_id=s.id
            WHERE c.assigned_staff_id=%s
            ORDER BY c.created_at DESC
        """, (staff["id"],))

        return cursor.fetchall()
    finally:
        cursor.close()
        db.close()


# ---------------- CANTEEN STAFF: UPDATE ASSIGNED COMPLAINT ----------------

@app.patch("/canteen/issues/{issue_id}")
def staff_update_issue(
    issue_id: int,
    data: StatusModel,
    staff=Depends(require_role("canteen_staff"))
):
    if data.status not in ["Pending", "In Progress", "Resolved"]:
        raise HTTPException(status_code=400, detail="Invalid status")

    db = get_db()
    cursor = db.cursor()

    try:
        cursor.execute("""
            SELECT id FROM canteen_issues
            WHERE id=%s AND assigned_staff_id=%s
        """, (issue_id, staff["id"]))

        if not cursor.fetchone():
            raise HTTPException(
                status_code=403,
                detail="You can update only complaints assigned to you"
            )

        cursor.execute("""
            UPDATE canteen_issues
            SET status=%s, resolution_remarks=%s
            WHERE id=%s
        """, (data.status, data.resolution_remarks, issue_id))

        db.commit()
        return {"message": "Assigned complaint updated successfully"}
    finally:
        cursor.close()
        db.close()


# ---------------- CANTEEN MENU MANAGEMENT ----------------

@app.get("/canteen/menu")
def get_canteen_menu(user=Depends(get_current_user)):
    db = get_db()
    cursor = db.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT * FROM canteen_menu
            ORDER BY category, item_name
        """)
        return cursor.fetchall()
    finally:
        cursor.close()
        db.close()


@app.post("/canteen/menu")
def add_menu_item(
    data: dict,
    staff=Depends(require_role("canteen_staff"))
):
    item_name = str(data.get("item_name", "")).strip()
    description = str(data.get("description", "")).strip()
    category = str(data.get("category", "")).strip()
    availability = data.get("availability", "Available")

    try:
        price = float(data.get("price"))
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="Enter a valid price")

    if not item_name or price < 0:
        raise HTTPException(status_code=400, detail="Enter a valid item name and price")

    if availability not in ["Available", "Unavailable"]:
        raise HTTPException(status_code=400, detail="Invalid availability")

    db = get_db()
    cursor = db.cursor()

    try:
        cursor.execute("""
            INSERT INTO canteen_menu
            (item_name, description, price, category, availability)
            VALUES (%s, %s, %s, %s, %s)
        """, (item_name, description, price, category, availability))

        db.commit()
        return {"message": "Menu item added successfully",
                "id": cursor.lastrowid}
    finally:
        cursor.close()
        db.close()


@app.put("/canteen/menu/{item_id}")
def update_menu_item(
    item_id: int,
    data: dict,
    staff=Depends(require_role("canteen_staff"))
):
    item_name = str(data.get("item_name", "")).strip()
    description = str(data.get("description", "")).strip()
    category = str(data.get("category", "")).strip()
    availability = data.get("availability", "Available")

    try:
        price = float(data.get("price"))
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="Enter a valid price")

    if not item_name or price < 0:
        raise HTTPException(status_code=400, detail="Enter a valid item name and price")

    if availability not in ["Available", "Unavailable"]:
        raise HTTPException(status_code=400, detail="Invalid availability")

    db = get_db()
    cursor = db.cursor()

    try:
        cursor.execute("""
            UPDATE canteen_menu
            SET item_name=%s, description=%s, price=%s,
                category=%s, availability=%s
            WHERE id=%s
        """, (item_name, description, price, category, availability, item_id))

        if cursor.rowcount == 0:
            cursor.execute("SELECT id FROM canteen_menu WHERE id=%s", (item_id,))
            if not cursor.fetchone():
                raise HTTPException(status_code=404, detail="Menu item not found")

        db.commit()
        return {"message": "Menu item updated successfully"}
    finally:
        cursor.close()
        db.close()


@app.delete("/canteen/menu/{item_id}")
def delete_menu_item(
    item_id: int,
    staff=Depends(require_role("canteen_staff"))
):
    db = get_db()
    cursor = db.cursor()

    try:
        cursor.execute(
            "DELETE FROM canteen_menu WHERE id=%s",
            (item_id,)
        )

        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Menu item not found")

        db.commit()
        return {"message": "Menu item deleted successfully"}
    finally:
        cursor.close()
        db.close()



# ================= CANTEEN FEEDBACK =================

@app.post("/canteen/feedback")
def submit_canteen_feedback(
    data: dict,
    user=Depends(require_role("student"))
):
    try:
        menu_item_id = int(data.get("menu_item_id"))
        rating = int(data.get("rating"))
        feedback = str(data.get("feedback", "")).strip()

        if rating < 1 or rating > 5:
            raise HTTPException(status_code=400, detail="Rating must be between 1 and 5.")

        if not feedback:
            raise HTTPException(status_code=400, detail="Please enter your feedback.")

        conn = get_db()
        cursor = conn.cursor(dictionary=True)

        cursor.execute(
            "SELECT id FROM canteen_menu WHERE id = %s",
            (menu_item_id,)
        )
        item = cursor.fetchone()

        if not item:
            cursor.close()
            conn.close()
            raise HTTPException(status_code=404, detail="Menu item not found.")

        cursor.execute(
            """INSERT INTO canteen_feedback
               (student_id, menu_item_id, rating, feedback)
               VALUES (%s, %s, %s, %s)""",
            (user["id"], menu_item_id, rating, feedback)
        )

        conn.commit()
        cursor.close()
        conn.close()

        return {"message": "Feedback submitted successfully!"}

    except HTTPException:
        raise
    except (ValueError, TypeError):
        raise HTTPException(status_code=400, detail="Invalid menu item or rating.")
    except Exception:
        raise HTTPException(status_code=500, detail="Unable to submit feedback.")


@app.get("/canteen/feedback")
def get_canteen_feedback(
    user=Depends(require_role("canteen_staff"))
):
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    cursor.execute("""
        SELECT f.id, s.name AS student_name,
               m.item_name, f.rating, f.feedback, f.created_at
        FROM canteen_feedback f
        JOIN students s ON f.student_id = s.id
        JOIN canteen_menu m ON f.menu_item_id = m.id
        ORDER BY f.created_at DESC
    """)

    feedback_list = cursor.fetchall()
    cursor.close()
    conn.close()

    return feedback_list



# ============ OVERALL CANTEEN FEEDBACK ============

@app.post("/canteen/overall-feedback")
def submit_overall_feedback(
    data: dict,
    user=Depends(require_role("student"))
):
    ratings = [
        data.get("food_quality"),
        data.get("hygiene"),
        data.get("staff_service"),
        data.get("overall_rating")
    ]

    try:
        ratings = [int(value) for value in ratings]
    except (ValueError, TypeError):
        raise HTTPException(status_code=400, detail="All ratings must be numbers.")

    if any(value < 1 or value > 5 for value in ratings):
        raise HTTPException(status_code=400, detail="Ratings must be between 1 and 5.")

    comments = str(data.get("comments", "")).strip()

    conn = get_db()
    cursor = conn.cursor()

    try:
        cursor.execute("""
            INSERT INTO canteen_overall_feedback
            (student_id, food_quality, hygiene, staff_service,
             overall_rating, comments)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (user["id"], *ratings, comments))

        conn.commit()
        return {"message": "Overall canteen feedback submitted successfully!"}

    except Exception:
        conn.rollback()
        raise HTTPException(status_code=500, detail="Unable to save feedback.")

    finally:
        cursor.close()
        conn.close()


@app.get("/canteen/overall-feedback")
def view_overall_feedback(
    user=Depends(require_role("canteen_staff"))
):
    conn = get_db()
    cursor = conn.cursor(dictionary=True)

    try:
        cursor.execute("""
            SELECT f.id, s.name AS student_name,
                   f.food_quality, f.hygiene, f.staff_service,
                   f.overall_rating, f.comments, f.created_at
            FROM canteen_overall_feedback f
            JOIN students s ON f.student_id = s.id
            ORDER BY f.created_at DESC
        """)

        return cursor.fetchall()

    finally:
        cursor.close()
        conn.close()

