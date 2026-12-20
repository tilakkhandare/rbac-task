# RBAC Admin Role & Protected Routes (SkillPilots Task)

## Quick Start
1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Seed test accounts:
   ```bash
   python seed_users.py
   ```
3. Run the server:
   ```bash
   python app.py
   ```
4. Open `http://127.0.0.1:5000` in your browser.

## Test Accounts
- **Admin:** `admin@example.com` / `Admin@123` (sees Admin Panel & can list/update user roles)
- **User:** `alice@example.com` / `User@123` (Admin Panel hidden; `GET /api/admin/users` returns `403`)
- **User:** `bob@example.com` / `User@123` (same as above)
