from flask import Flask, render_template, request, jsonify, redirect, url_for, session, flash
from flask_mysqldb import MySQL
from datetime import datetime, timedelta
from functools import wraps
import MySQLdb.cursors
import os
import base64
from werkzeug.utils import secure_filename
from flask import send_from_directory

app = Flask(__name__)

# Configuration
app.config['MYSQL_HOST'] = 'localhost'
app.config['MYSQL_USER'] = 'root'
app.config['MYSQL_PASSWORD'] = ''  # XAMPP default (empty password)
app.config['MYSQL_DB'] = 'warrant_management'
app.config['SECRET_KEY'] = 'warrant_system_secret_key_2024'

# File upload configuration
UPLOAD_FOLDER = 'static/uploads/mugshots'
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'bmp'}
MAX_FILE_SIZE = 16 * 1024 * 1024  # 16MB

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = MAX_FILE_SIZE

# Create upload folder if it doesn't exist
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# Initialize MySQL
mysql = MySQL(app)

# ============================================================================
# FILE UPLOAD ROUTE
# ============================================================================

@app.route('/uploads/<filename>')
def uploaded_file(filename):
    """Serve uploaded files from the mugshots directory"""
    return send_from_directory('static/uploads/mugshots', filename)

# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def get_file_extension(filename):
    return filename.rsplit('.', 1)[1].lower() if '.' in filename else 'jpg'

# ============================================================================
# DECORATORS FOR AUTHENTICATION & ROLE-BASED ACCESS
# ============================================================================

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'logged_in' not in session:
            flash('Please login first.', 'danger')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'logged_in' not in session:
            flash('Please login first.', 'danger')
            return redirect(url_for('login'))
        if session.get('role') != 'Admin':
            flash('Unauthorized access. Admin only.', 'danger')
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated_function

def warrant_officer_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'logged_in' not in session:
            flash('Please login first.', 'danger')
            return redirect(url_for('login'))
        if session.get('role') not in ['Admin', 'Warrant Officer']:
            flash('Unauthorized access.', 'danger')
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated_function

# ============================================================================
# AUDIT LOG HELPER
# ============================================================================

def log_action(user_id, action):
    try:
        cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
        cursor.execute(
            "INSERT INTO audit_logs (user_id, action, timestamp) VALUES (%s, %s, %s)",
            (user_id, action, datetime.now())
        )
        mysql.connection.commit()
        cursor.close()
    except Exception as e:
        print(f"Error logging action: {str(e)}")

# ============================================================================
# ROUTES
# ============================================================================

# HOME & LOGIN
@app.route('/')
def index():
    if 'logged_in' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        
        if not username or not password:
            flash('Username and password are required.', 'danger')
            return render_template('login.html')
        
        try:
            cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
            cursor.execute("SELECT * FROM users WHERE username = %s AND password = %s", (username, password))
            user = cursor.fetchone()
            cursor.close()
            
            if user:
                if not user['active']:
                    flash('Your account is inactive. Contact administrator.', 'danger')
                    return render_template('login.html')
                
                session['logged_in'] = True
                session['user_id'] = user['user_id']
                session['username'] = user['username']
                session['name'] = user['name']
                session['role'] = user['role']
                flash(f'Welcome, {user["name"]}!', 'success')
                log_action(user['user_id'], f'Logged in as {user["role"]}')
                return redirect(url_for('dashboard'))
            else:
                flash('Invalid username or password.', 'danger')
        except Exception as e:
            flash(f'Database error: {str(e)}', 'danger')
    
    return render_template('login.html')

@app.route('/logout')
def logout():
    if 'user_id' in session:
        log_action(session['user_id'], 'Logged out')
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))

# DASHBOARD
@app.route('/dashboard')
@login_required
def dashboard():
    try:
        cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
        
        # Get statistics
        cursor.execute("SELECT COUNT(*) as total FROM warrants")
        total_warrants = cursor.fetchone()['total']
        
        cursor.execute("SELECT COUNT(*) as pending FROM warrants WHERE status = 'Pending'")
        pending_warrants = cursor.fetchone()['pending']
        
        cursor.execute("SELECT COUNT(*) as served FROM warrants WHERE status = 'Served'")
        served_warrants = cursor.fetchone()['served']
        
        cursor.execute("SELECT COUNT(*) as unserved FROM warrants WHERE status = 'Unserved'")
        unserved_warrants = cursor.fetchone()['unserved']
        
        cursor.close()
        
        return render_template('dashboard.html',
                             total=total_warrants,
                             pending=pending_warrants,
                             served=served_warrants,
                             unserved=unserved_warrants)
    except Exception as e:
        flash(f'Error loading dashboard: {str(e)}', 'danger')
        return render_template('dashboard.html', total=0, pending=0, served=0, unserved=0)

# ============================================================================
# WARRANT MANAGEMENT ROUTES
# ============================================================================

@app.route('/warrants')
@login_required
def warrant_list():
    try:
        cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
        cursor.execute("""
            SELECT w.*, u.name as assigned_officer_name 
            FROM warrants w 
            LEFT JOIN users u ON w.assigned_officer_id = u.user_id 
            ORDER BY w.date_issued DESC
        """)
        warrants = cursor.fetchall()
        cursor.close()
        return render_template('warrants/list.html', warrants=warrants)
    except Exception as e:
        flash(f'Error loading warrants: {str(e)}', 'danger')
        return render_template('warrants/list.html', warrants=[])

@app.route('/warrant/new', methods=['GET', 'POST'])
@warrant_officer_required
def new_warrant():
    if request.method == 'POST':
        try:
            # Validate required fields
            name = request.form.get('name', '').strip()
            case_number = request.form.get('case_number', '').strip()
            offense = request.form.get('offense', '').strip()
            court = request.form.get('court', '').strip()
            judge = request.form.get('judge', '').strip()
            date_issued = request.form.get('date_issued', '').strip()
            barangay = request.form.get('barangay', '').strip()
            address = request.form.get('address', '').strip()
            
            if not all([name, case_number, offense, court, judge, date_issued, barangay, address]):
                flash('All required fields must be filled.', 'danger')
                return render_template('warrants/new.html')
            
            # Handle mugshot upload
            mugshot_filename = None
            
            if 'mugshot' in request.files:
                file = request.files['mugshot']
                if file and file.filename and allowed_file(file.filename):
                    try:
                        # Create filename: mugshot_case-number_timestamp.ext
                        ext = get_file_extension(file.filename)
                        timestamp = int(datetime.now().timestamp() * 1000)
                        mugshot_filename = f"mugshot_{case_number}_{timestamp}.{ext}"
                        
                        # Save file to disk
                        file.save(os.path.join(UPLOAD_FOLDER, mugshot_filename))
                    except Exception as e:
                        flash(f'Error processing mugshot: {str(e)}', 'danger')
                        return render_template('warrants/new.html')
                elif file and file.filename:
                    flash('Invalid file type. Only JPG, PNG, GIF, and BMP are allowed.', 'danger')
                    return render_template('warrants/new.html')
            
            cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
            
            data = {
                'name': name,
                'alias': request.form.get('alias', '').strip(),
                'case_number': case_number,
                'offense': offense,
                'court': court,
                'judge': judge,
                'date_issued': date_issued,
                'barangay': barangay,
                'address': address,
                'mugshot_filename': mugshot_filename,
                'created_by': session['user_id'],
                'created_at': datetime.now()
            }
            
            cursor.execute("""
                INSERT INTO warrants 
                (name, alias, case_number, offense, court, judge, date_issued, barangay, address, status, mugshot_filename, created_by, created_at)
                VALUES (%(name)s, %(alias)s, %(case_number)s, %(offense)s, %(court)s, %(judge)s, %(date_issued)s, %(barangay)s, %(address)s, 'Pending', %(mugshot_filename)s, %(created_by)s, %(created_at)s)
            """, data)
            
            mysql.connection.commit()
            cursor.close()
            
            log_action(session['user_id'], f"Created warrant for {data['name']} (Case: {data['case_number']}) with mugshot")
            flash('Warrant created successfully with mugshot photo!', 'success')
            return redirect(url_for('warrant_list'))
        except Exception as e:
            if 'Duplicate entry' in str(e):
                flash('Case number already exists. Please use a unique case number.', 'danger')
            else:
                flash(f'Error creating warrant: {str(e)}', 'danger')
    
    return render_template('warrants/new.html')

@app.route('/warrant/<int:warrant_id>')
@login_required
def view_warrant(warrant_id):
    try:
        cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
        cursor.execute("""
            SELECT w.*, u.name as assigned_officer_name 
            FROM warrants w 
            LEFT JOIN users u ON w.assigned_officer_id = u.user_id 
            WHERE w.warrant_id = %s
        """, (warrant_id,))
        warrant = cursor.fetchone()
        cursor.close()
        
        if not warrant:
            flash('Warrant not found.', 'danger')
            return redirect(url_for('warrant_list'))
        
        return render_template('warrants/view.html', warrant=warrant)
    except Exception as e:
        flash(f'Error loading warrant: {str(e)}', 'danger')
        return redirect(url_for('warrant_list'))

@app.route('/warrant/<int:warrant_id>/edit', methods=['GET', 'POST'])
@warrant_officer_required
def edit_warrant(warrant_id):
    try:
        cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
        cursor.execute("SELECT * FROM warrants WHERE warrant_id = %s", (warrant_id,))
        warrant = cursor.fetchone()
        
        if not warrant:
            flash('Warrant not found.', 'danger')
            cursor.close()
            return redirect(url_for('warrant_list'))
        
        if request.method == 'POST':
            name = request.form.get('name', '').strip()
            offense = request.form.get('offense', '').strip()
            court = request.form.get('court', '').strip()
            judge = request.form.get('judge', '').strip()
            date_issued = request.form.get('date_issued', '').strip()
            barangay = request.form.get('barangay', '').strip()
            address = request.form.get('address', '').strip()
            
            if not all([name, offense, court, judge, date_issued, barangay, address]):
                flash('All fields are required.', 'danger')
                cursor.close()
                return render_template('warrants/edit.html', warrant=warrant)
            
            # Handle mugshot upload/update
            mugshot_filename = warrant['mugshot_filename']  # Keep existing if not updated
            
            if 'mugshot' in request.files:
                file = request.files['mugshot']
                if file and file.filename and allowed_file(file.filename):
                    try:
                        # Delete old mugshot if exists
                        if mugshot_filename:
                            old_path = os.path.join(UPLOAD_FOLDER, mugshot_filename)
                            if os.path.exists(old_path):
                                os.remove(old_path)
                        
                        # Save new mugshot
                        ext = get_file_extension(file.filename)
                        timestamp = int(datetime.now().timestamp() * 1000)
                        mugshot_filename = f"mugshot_{warrant['case_number']}_{timestamp}.{ext}"
                        file.save(os.path.join(UPLOAD_FOLDER, mugshot_filename))
                    except Exception as e:
                        flash(f'Error processing mugshot: {str(e)}', 'danger')
                        cursor.close()
                        return render_template('warrants/edit.html', warrant=warrant)
                elif file and file.filename:
                    flash('Invalid file type. Only JPG, PNG, GIF, and BMP are allowed.', 'danger')
                    cursor.close()
                    return render_template('warrants/edit.html', warrant=warrant)
            
            data = {
                'name': name,
                'alias': request.form.get('alias', '').strip(),
                'offense': offense,
                'court': court,
                'judge': judge,
                'date_issued': date_issued,
                'barangay': barangay,
                'address': address,
                'mugshot_filename': mugshot_filename,
                'warrant_id': warrant_id
            }
            
            cursor.execute("""
                UPDATE warrants 
                SET name=%(name)s, alias=%(alias)s, offense=%(offense)s, 
                    court=%(court)s, judge=%(judge)s, date_issued=%(date_issued)s, 
                    barangay=%(barangay)s, address=%(address)s, mugshot_filename=%(mugshot_filename)s
                WHERE warrant_id=%(warrant_id)s
            """, data)
            
            mysql.connection.commit()
            cursor.close()
            
            log_action(session['user_id'], f"Updated warrant #{warrant_id} for {data['name']}")
            flash('Warrant updated successfully!', 'success')
            return redirect(url_for('view_warrant', warrant_id=warrant_id))
        
        cursor.close()
        return render_template('warrants/edit.html', warrant=warrant)
    except Exception as e:
        flash(f'Error updating warrant: {str(e)}', 'danger')
        return redirect(url_for('warrant_list'))

@app.route('/warrant/<int:warrant_id>/delete', methods=['POST'])
@admin_required
def delete_warrant(warrant_id):
    try:
        cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
        cursor.execute("SELECT name, mugshot_filename FROM warrants WHERE warrant_id = %s", (warrant_id,))
        warrant = cursor.fetchone()
        
        if warrant:
            # Delete mugshot file if exists
            if warrant['mugshot_filename']:
                mugshot_path = os.path.join(UPLOAD_FOLDER, warrant['mugshot_filename'])
                if os.path.exists(mugshot_path):
                    try:
                        os.remove(mugshot_path)
                    except Exception as e:
                        print(f"Error deleting mugshot file: {str(e)}")
            
            cursor.execute("DELETE FROM warrants WHERE warrant_id = %s", (warrant_id,))
            mysql.connection.commit()
            log_action(session['user_id'], f"Deleted warrant #{warrant_id} for {warrant['name']}")
            flash('Warrant deleted successfully!', 'success')
        else:
            flash('Warrant not found.', 'danger')
        
        cursor.close()
    except Exception as e:
        flash(f'Error deleting warrant: {str(e)}', 'danger')
    
    return redirect(url_for('warrant_list'))

# ============================================================================
# WARRANT ASSIGNMENT
# ============================================================================

@app.route('/warrant/<int:warrant_id>/assign', methods=['GET', 'POST'])
@admin_required
def assign_warrant(warrant_id):
    try:
        cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
        cursor.execute("SELECT * FROM warrants WHERE warrant_id = %s", (warrant_id,))
        warrant = cursor.fetchone()
        
        if not warrant:
            flash('Warrant not found.', 'danger')
            cursor.close()
            return redirect(url_for('warrant_list'))
        
        cursor.execute("SELECT user_id, name FROM users WHERE role IN ('Admin', 'Warrant Officer') AND active = 1")
        officers = cursor.fetchall()
        
        if request.method == 'POST':
            officer_id = request.form.get('officer_id', '').strip()
            
            if not officer_id:
                flash('Please select an officer.', 'danger')
                cursor.close()
                return render_template('warrants/assign.html', warrant=warrant, officers=officers)
            
            try:
                officer_id = int(officer_id)
            except ValueError:
                flash('Invalid officer selection.', 'danger')
                cursor.close()
                return render_template('warrants/assign.html', warrant=warrant, officers=officers)
            
            cursor.execute(
                "UPDATE warrants SET assigned_officer_id = %s WHERE warrant_id = %s",
                (officer_id, warrant_id)
            )
            mysql.connection.commit()
            
            cursor.execute("SELECT name FROM users WHERE user_id = %s", (officer_id,))
            officer = cursor.fetchone()
            
            log_action(session['user_id'], f"Assigned warrant #{warrant_id} to {officer['name']}")
            flash(f'Warrant assigned to {officer["name"]}!', 'success')
            cursor.close()
            return redirect(url_for('view_warrant', warrant_id=warrant_id))
        
        cursor.close()
        return render_template('warrants/assign.html', warrant=warrant, officers=officers)
    except Exception as e:
        flash(f'Error assigning warrant: {str(e)}', 'danger')
        return redirect(url_for('warrant_list'))

# ============================================================================
# WARRANT STATUS UPDATE
# ============================================================================

@app.route('/warrant/<int:warrant_id>/update-status', methods=['GET', 'POST'])
@warrant_officer_required
def update_status(warrant_id):
    try:
        cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
        cursor.execute("SELECT * FROM warrants WHERE warrant_id = %s", (warrant_id,))
        warrant = cursor.fetchone()
        
        if not warrant:
            flash('Warrant not found.', 'danger')
            cursor.close()
            return redirect(url_for('warrant_list'))
        
        if request.method == 'POST':
            status = request.form.get('status', '').strip()
            
            if not status:
                flash('Please select a status.', 'danger')
                cursor.close()
                return render_template('warrants/update_status.html', warrant=warrant)
            
            date_served = request.form.get('date_served', '').strip() if status == 'Served' else None
            place_served = request.form.get('place_served', '').strip()
            remarks = request.form.get('remarks', '').strip()
            
            if status == 'Served' and not date_served:
                flash('Date served is required for served warrants.', 'danger')
                cursor.close()
                return render_template('warrants/update_status.html', warrant=warrant)
            
            cursor.execute("""
                UPDATE warrants 
                SET status=%s, date_served=%s, place_served=%s, remarks=%s, updated_at=%s
                WHERE warrant_id=%s
            """, (status, date_served, place_served, remarks, datetime.now(), warrant_id))
            
            mysql.connection.commit()
            cursor.close()
            
            log_action(session['user_id'], f"Updated warrant #{warrant_id} status to {status}")
            flash(f'Warrant status updated to {status}!', 'success')
            return redirect(url_for('view_warrant', warrant_id=warrant_id))
        
        cursor.close()
        return render_template('warrants/update_status.html', warrant=warrant)
    except Exception as e:
        flash(f'Error updating status: {str(e)}', 'danger')
        return redirect(url_for('warrant_list'))

# ============================================================================
# SEARCH FUNCTIONALITY
# ============================================================================

@app.route('/search', methods=['GET'])
@login_required
def search():
    try:
        query = request.args.get('q', '').strip()
        search_type = request.args.get('type', 'name')
        warrants = []
        
        if not query:
            flash('Please enter a search term.', 'warning')
            return render_template('search_results.html', warrants=[], query=query, search_type=search_type)
        
        cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
        
        if search_type == 'name':
            cursor.execute("""
                SELECT w.*, u.name as assigned_officer_name 
                FROM warrants w 
                LEFT JOIN users u ON w.assigned_officer_id = u.user_id 
                WHERE w.name LIKE %s OR w.alias LIKE %s
                ORDER BY w.date_issued DESC
            """, (f'%{query}%', f'%{query}%'))
        elif search_type == 'case_number':
            cursor.execute("""
                SELECT w.*, u.name as assigned_officer_name 
                FROM warrants w 
                LEFT JOIN users u ON w.assigned_officer_id = u.user_id 
                WHERE w.case_number LIKE %s
                ORDER BY w.date_issued DESC
            """, (f'%{query}%',))
        elif search_type == 'barangay':
            cursor.execute("""
                SELECT w.*, u.name as assigned_officer_name 
                FROM warrants w 
                LEFT JOIN users u ON w.assigned_officer_id = u.user_id 
                WHERE w.barangay LIKE %s
                ORDER BY w.date_issued DESC
            """, (f'%{query}%',))
        elif search_type == 'offense':
            cursor.execute("""
                SELECT w.*, u.name as assigned_officer_name 
                FROM warrants w 
                LEFT JOIN users u ON w.assigned_officer_id = u.user_id 
                WHERE w.offense LIKE %s
                ORDER BY w.date_issued DESC
            """, (f'%{query}%',))
        
        warrants = cursor.fetchall()
        cursor.close()
        
        return render_template('search_results.html', warrants=warrants, query=query, search_type=search_type)
    except Exception as e:
        flash(f'Error searching: {str(e)}', 'danger')
        return render_template('search_results.html', warrants=[], query='', search_type='name')

# ============================================================================
# REPORTS
# ============================================================================

@app.route('/reports')
@login_required
def reports():
    try:
        cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
        
        today = datetime.now().date()
        thirty_days_ago = today - timedelta(days=30)
        
        # Daily served
        cursor.execute("""
            SELECT w.*, u.name as officer_name 
            FROM warrants w 
            LEFT JOIN users u ON w.assigned_officer_id = u.user_id 
            WHERE w.status = 'Served' AND DATE(w.date_served) = %s
            ORDER BY w.date_served DESC
        """, (today,))
        daily_served = cursor.fetchall()
        
        # Monthly served
        cursor.execute("""
            SELECT w.*, u.name as officer_name 
            FROM warrants w 
            LEFT JOIN users u ON w.assigned_officer_id = u.user_id 
            WHERE w.status = 'Served' AND DATE(w.date_served) >= %s
            ORDER BY w.date_served DESC
        """, (thirty_days_ago,))
        monthly_served = cursor.fetchall()
        
        # Pending
        cursor.execute("""
            SELECT w.*, u.name as officer_name 
            FROM warrants w 
            LEFT JOIN users u ON w.assigned_officer_id = u.user_id 
            WHERE w.status = 'Pending'
            ORDER BY w.date_issued DESC
        """)
        pending = cursor.fetchall()
        
        # Unserved
        cursor.execute("""
            SELECT w.*, u.name as officer_name 
            FROM warrants w 
            LEFT JOIN users u ON w.assigned_officer_id = u.user_id 
            WHERE w.status = 'Unserved'
            ORDER BY w.date_issued DESC
        """)
        unserved = cursor.fetchall()
        
        cursor.close()
        
        return render_template('reports.html',
                             daily_served=daily_served,
                             monthly_served=monthly_served,
                             pending=pending,
                             unserved=unserved)
    except Exception as e:
        flash(f'Error loading reports: {str(e)}', 'danger')
        return render_template('reports.html', daily_served=[], monthly_served=[], pending=[], unserved=[])

# ============================================================================
# USER MANAGEMENT (ADMIN ONLY)
# ============================================================================

@app.route('/users')
@admin_required
def user_list():
    try:
        cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
        cursor.execute("SELECT * FROM users ORDER BY name ASC")
        users = cursor.fetchall()
        cursor.close()
        return render_template('users/list.html', users=users)
    except Exception as e:
        flash(f'Error loading users: {str(e)}', 'danger')
        return render_template('users/list.html', users=[])

@app.route('/user/new', methods=['GET', 'POST'])
@admin_required
def new_user():
    if request.method == 'POST':
        try:
            name = request.form.get('name', '').strip()
            username = request.form.get('username', '').strip()
            password = request.form.get('password', '').strip()
            role = request.form.get('role', '').strip()
            
            if not all([name, username, password, role]):
                flash('All fields are required.', 'danger')
                return render_template('users/new.html')
            
            if len(password) < 4:
                flash('Password must be at least 4 characters.', 'danger')
                return render_template('users/new.html')
            
            cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
            cursor.execute("SELECT user_id FROM users WHERE username = %s", (username,))
            
            if cursor.fetchone():
                flash('Username already exists.', 'danger')
                cursor.close()
                return render_template('users/new.html')
            
            cursor.execute("""
                INSERT INTO users (name, username, password, role, active)
                VALUES (%s, %s, %s, %s, 1)
            """, (name, username, password, role))
            
            mysql.connection.commit()
            cursor.close()
            
            log_action(session['user_id'], f"Created user: {name} ({role})")
            flash('User created successfully!', 'success')
            return redirect(url_for('user_list'))
        except Exception as e:
            flash(f'Error creating user: {str(e)}', 'danger')
    
    return render_template('users/new.html')

@app.route('/user/<int:user_id>/edit', methods=['GET', 'POST'])
@admin_required
def edit_user(user_id):
    try:
        cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
        cursor.execute("SELECT * FROM users WHERE user_id = %s", (user_id,))
        user = cursor.fetchone()
        
        if not user:
            flash('User not found.', 'danger')
            cursor.close()
            return redirect(url_for('user_list'))
        
        if request.method == 'POST':
            name = request.form.get('name', '').strip()
            role = request.form.get('role', '').strip()
            active = 1 if request.form.get('active') else 0
            
            if not name or not role:
                flash('Name and role are required.', 'danger')
                cursor.close()
                return render_template('users/edit.html', user=user)
            
            cursor.execute("""
                UPDATE users SET name=%s, role=%s, active=%s WHERE user_id=%s
            """, (name, role, active, user_id))
            
            mysql.connection.commit()
            cursor.close()
            
            log_action(session['user_id'], f"Updated user: {name}")
            flash('User updated successfully!', 'success')
            return redirect(url_for('user_list'))
        
        cursor.close()
        return render_template('users/edit.html', user=user)
    except Exception as e:
        flash(f'Error updating user: {str(e)}', 'danger')
        return redirect(url_for('user_list'))

@app.route('/user/<int:user_id>/deactivate', methods=['POST'])
@admin_required
def deactivate_user(user_id):
    try:
        if user_id == session['user_id']:
            flash('Cannot deactivate your own account.', 'danger')
            return redirect(url_for('user_list'))
        
        cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
        cursor.execute("SELECT name FROM users WHERE user_id = %s", (user_id,))
        user = cursor.fetchone()
        
        if user:
            cursor.execute("UPDATE users SET active = 0 WHERE user_id = %s", (user_id,))
            mysql.connection.commit()
            log_action(session['user_id'], f"Deactivated user: {user['name']}")
            flash(f'User {user["name"]} deactivated.', 'success')
        else:
            flash('User not found.', 'danger')
        
        cursor.close()
    except Exception as e:
        flash(f'Error deactivating user: {str(e)}', 'danger')
    
    return redirect(url_for('user_list'))

# ============================================================================
# AUDIT LOGS
# ============================================================================

@app.route('/audit-logs')
@admin_required
def audit_logs():
    try:
        cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
        cursor.execute("""
            SELECT al.*, u.name as user_name 
            FROM audit_logs al 
            LEFT JOIN users u ON al.user_id = u.user_id 
            ORDER BY al.timestamp DESC 
            LIMIT 500
        """)
        logs = cursor.fetchall()
        cursor.close()
        return render_template('audit.html', logs=logs)
    except Exception as e:
        flash(f'Error loading audit logs: {str(e)}', 'danger')
        return render_template('audit.html', logs=[])

# ============================================================================
# ERROR HANDLERS
# ============================================================================

@app.errorhandler(404)
def not_found(e):
    return render_template('errors/404.html'), 404

@app.errorhandler(500)
def server_error(e):
    return render_template('errors/500.html'), 500

@app.before_request
def check_user_active():
    """Check if user is still active on each request"""
    if 'user_id' in session:
        try:
            cursor = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
            cursor.execute("SELECT active FROM users WHERE user_id = %s", (session['user_id'],))
            user = cursor.fetchone()
            cursor.close()
            
            if not user or not user['active']:
                session.clear()
                flash('Your account has been deactivated.', 'danger')
                return redirect(url_for('login'))
        except Exception as e:
            print(f"Error checking user status: {str(e)}")


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)