

from flask import (Flask, render_template, request, redirect, url_for, session,
                   jsonify, flash, Blueprint)
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta
import ipaddress
import os
import secrets
import string

#config
app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'a-secure-random-string-for-dev')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///campuspresence.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
admin_bp = Blueprint('admin', __name__, url_prefix='/admin')

#db
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    role = db.Column(db.String(20), nullable=False)
    student_id = db.Column(db.String(20), unique=True, nullable=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=True)
    class_section = db.Column(db.String(10), nullable=True)
    is_active = db.Column(db.Boolean, default=True)
    must_change_password = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    last_login = db.Column(db.DateTime, nullable=True)
    subject = db.Column(db.String(100), nullable=True)
    device_id = db.Column(db.String(36), unique=True, nullable=True)

class AttendanceSession(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    teacher_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    subject = db.Column(db.String(100), nullable=False)
    start_time = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    end_time = db.Column(db.DateTime, nullable=False)
    is_active = db.Column(db.Boolean, default=True)
    allowed_ip_range = db.Column(db.String(50), nullable=False)
    emergency_code = db.Column(db.String(8), nullable=False)
    teacher = db.relationship('User', backref='sessions')
    class_section = db.Column(db.String(10), nullable=False)

class Attendance(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.Integer, db.ForeignKey('attendance_session.id'), nullable=False)
    student_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    marked_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    ip_address = db.Column(db.String(45), nullable=False)
    method = db.Column(db.String(20), default='network')

class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    action = db.Column(db.String(100), nullable=False)
    details = db.Column(db.Text, nullable=True)
    ip_address = db.Column(db.String(45), nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    user = db.relationship('User', backref='audit_logs')

class TempPassword(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    temp_password = db.Column(db.String(20), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_used = db.Column(db.Boolean, default=False)
    user = db.relationship('User', backref='temp_passwords')


#helpers
def generate_random_password(length=10): return ''.join(secrets.choice(string.ascii_letters + string.digits) for i in range(length))
def generate_emergency_code(length=8): return ''.join(secrets.choice(string.ascii_uppercase + string.digits) for i in range(length))
def get_client_ip(): return request.headers.getlist("X-Forwarded-For")[0] if request.headers.getlist("X-Forwarded-For") else request.remote_addr
def is_valid_college_network(ip, cidr):
    try: return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except: return False
def log_action(user_id, action, details=None):
    try:
        db.session.add(AuditLog(user_id=user_id, action=action, details=details, ip_address=get_client_ip()))
        db.session.commit()
    except Exception as e: app.logger.error(f"Audit log error: {e}")

def login_required(f):
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session: return redirect(url_for('login'))
        return f(*args, **kwargs)
    decorated_function.__name__ = f.__name__
    return decorated_function
def admin_required(f):
    def decorated_function(*args, **kwargs):
        if session.get('role') != 'admin': return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    decorated_function.__name__ = f.__name__
    return decorated_function
def teacher_required(f):
    def decorated_function(*args, **kwargs):
        if session.get('role') not in ['teacher', 'admin']: return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    decorated_function.__name__ = f.__name__
    return decorated_function

#user

@app.route('/')
def index(): return render_template('index.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        user = User.query.filter_by(username=request.form['username'].strip(), is_active=True).first()
        if user and check_password_hash(user.password_hash, request.form['password']):
            session.update({'user_id': user.id, 'role': user.role, 'username': user.username})
            if user.must_change_password:
                flash('Please change your temporary password.', 'info')
                return redirect(url_for('change_password'))
            return redirect(url_for('dashboard'))
        flash('Invalid username or password.', 'danger')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.', 'success')
    return redirect(url_for('index'))

@app.route('/change_password', methods=['GET', 'POST'])
@login_required
def change_password():
    user = User.query.get(session['user_id'])
    if request.method == 'POST':
        if not check_password_hash(user.password_hash, request.form['current_password']):
            flash('Current password is incorrect.', 'danger')
        elif len(request.form['new_password']) < 8:
            flash('New password must be at least 8 characters.', 'warning')
        elif request.form['new_password'] != request.form['confirm_password']:
            flash('New passwords do not match.', 'danger')
        else:
            user.password_hash = generate_password_hash(request.form['new_password'])
            user.must_change_password = False
            db.session.commit()
            flash('Password changed successfully!', 'success')
            return redirect(url_for('dashboard'))
    return render_template('change_password.html', user=user)

@app.route('/dashboard')
@login_required
def dashboard():
    user = User.query.get(session['user_id'])
    if user.role == 'admin':
        stats = {
            'total_users': User.query.count(), 'total_teachers': User.query.filter_by(role='teacher').count(),
            'total_students': User.query.filter_by(role='student').count(), 'active_sessions': AttendanceSession.query.filter_by(is_active=True).count(),
            'class_A': User.query.filter_by(role='student', class_section='A').count(), 'class_B': User.query.filter_by(role='student', class_section='B').count(),
            'class_C': User.query.filter_by(role='student', class_section='C').count()
        }
        return render_template('admin_dashboard.html', user=user, stats=stats)
    elif user.role == 'teacher':
        active_sessions = AttendanceSession.query.filter_by(teacher_id=user.id, is_active=True).all()
        return render_template('teacher_dashboard.html', user=user, sessions=active_sessions)
    else: # student
        available_sessions = db.session.query(AttendanceSession, User).join(User).filter(
            AttendanceSession.is_active == True, AttendanceSession.end_time >= datetime.utcnow(),
            AttendanceSession.class_section == user.class_section).all()
        marked_ids = [att.session_id for att in Attendance.query.filter_by(student_id=user.id).all()]
        return render_template('student_dashboard.html', user=user, sessions=available_sessions, marked_ids=marked_ids)

@app.route('/create_session', methods=['GET', 'POST'])
@teacher_required
def create_session():
    user = User.query.get(session['user_id'])
    if request.method == 'POST':
        subject = user.subject if request.form.get('subject_choice') == 'default' else request.form.get('substitute_subject')
        new_session = AttendanceSession(
            teacher_id=user.id, subject=subject, class_section=request.form['class_section'],
            end_time=datetime.utcnow() + timedelta(minutes=int(request.form['duration'])),
            allowed_ip_range=request.form['ip_range'], emergency_code=generate_emergency_code())
        db.session.add(new_session)
        db.session.commit()
        flash(f"Session for '{subject}' (Class {new_session.class_section}) created!", 'success')
        return redirect(url_for('dashboard'))
    return render_template('create_session.html', user=user)

@app.route('/mark_attendance/<int:session_id>', methods=['POST'])
@login_required
def mark_attendance(session_id):
    user, device_id = User.query.get(session['user_id']), request.json.get('device_id')
    att_session = AttendanceSession.query.get_or_404(session_id)
    if not device_id: return jsonify({'success': False, 'message': 'Device ID missing.'})
    
    if user.device_id is None:
        user.device_id = device_id
        db.session.commit()
    elif user.device_id != device_id:
        log_action(user.id, 'PROXY_ATTEMPT_BLOCKED')
        return jsonify({'success': False, 'message': 'Proxy blocked. This account is bound to another device.'})
        
    if not is_valid_college_network(get_client_ip(), att_session.allowed_ip_range):
        log_action(user.id, 'ATTENDANCE_BLOCKED', 'Invalid IP')
        return jsonify({'success': False, 'message': 'You are not on an authorized network.'})
        
    db.session.add(Attendance(session_id=session_id, student_id=user.id, ip_address=get_client_ip()))
    db.session.commit()
    return jsonify({'success': True, 'message': 'Attendance marked!'})

@app.route('/emergency_attendance', methods=['POST'])
@login_required
def emergency_attendance():
    user = User.query.get(session['user_id'])
    device_id = request.json.get('device_id')
    code = request.json.get('emergency_code', '').strip().upper()
    att_session = AttendanceSession.query.filter_by(emergency_code=code, is_active=True).first()
    if not device_id: return jsonify({'success': False, 'message': 'Device ID missing.'})

    if user.device_id is None:
        user.device_id = device_id
        db.session.commit()
    elif user.device_id != device_id:
        log_action(user.id, 'PROXY_ATTEMPT_BLOCKED')
        return jsonify({'success': False, 'message': 'Proxy blocked. This account is bound to another device.'})

    if not att_session or datetime.utcnow() > att_session.end_time:
        log_action(user.id, 'EMERGENCY_CODE_FAILED', f'Invalid code: {code}')
        return jsonify({'success': False, 'message': 'Invalid or expired emergency code.'})
        
    db.session.add(Attendance(session_id=att_session.id, student_id=user.id, ip_address=get_client_ip(), method='emergency_code'))
    db.session.commit()
    return jsonify({'success': True, 'message': f'Attendance marked for {att_session.subject}!'})

@app.route('/view_attendance/<int:session_id>')
@teacher_required
def view_attendance(session_id):
    att_session = AttendanceSession.query.get_or_404(session_id)
    records = db.session.query(Attendance, User).join(User).filter(Attendance.session_id == session_id).all()
    return render_template('view_attendance.html', session=att_session, records=records)

@app.route('/end_session/<int:session_id>', methods=['POST'])
@teacher_required
def end_session(session_id):
    att_session = AttendanceSession.query.get_or_404(session_id)
    att_session.is_active = False
    db.session.commit()
    return redirect(url_for('dashboard'))

@app.route('/debug/my_ip')
def debug_my_ip():
    client_ip = get_client_ip()
    return f"""<div style="font-family: Arial, sans-serif; padding: 20px;"><h2>Your IP Address is:</h2><h1 style="color: blue;">{client_ip}</h1></div>"""

#admin
@admin_bp.before_request
@login_required
@admin_required
def before_request(): pass

@admin_bp.route('/users')
def users():
    all_users = User.query.order_by(User.role, User.name).all()
    return render_template('admin_users.html', users=all_users)

@admin_bp.route('/add_user', methods=['GET', 'POST'])
def add_user():
    if request.method == 'POST':
        temp_pass = generate_random_password()
        new_user = User(
            username=request.form['username'], name=request.form['name'], role=request.form['role'],
            subject=request.form.get('subject'), password_hash=generate_password_hash(temp_pass),
            class_section=request.form.get('class_section'), student_id=request.form.get('student_id'))
        db.session.add(new_user)
        db.session.flush()
        db.session.add(TempPassword(user_id=new_user.id, temp_password=temp_pass))
        db.session.commit()
        return redirect(url_for('admin.users'))
    return render_template('admin_add_user.html')

@admin_bp.route('/bulk_add_users', methods=['GET', 'POST'])
def bulk_add_users():
    return render_template('admin_bulk_add_users.html')

@admin_bp.route('/audit_logs')
def audit_logs():
    page = request.args.get('page', 1, type=int)
    logs = AuditLog.query.order_by(AuditLog.timestamp.desc()).paginate(page=page, per_page=25)
    return render_template('admin_audit_logs.html', logs=logs)

@admin_bp.route('/reset_device/<int:user_id>', methods=['POST'])
def reset_device(user_id):
    user = User.query.get_or_404(user_id)
    user.device_id = None
    db.session.commit()
    flash(f'Device binding reset for {user.name}.', 'success')
    return redirect(url_for('admin.users'))

@admin_bp.route('/teachers')
def teachers():
    all_teachers = User.query.filter_by(role='teacher').order_by(User.name).all()
    return render_template('admin_teachers.html', teachers=all_teachers)

@admin_bp.route('/class_students/<string:class_section>')
def class_students(class_section):
    students = User.query.filter_by(role='student', class_section=class_section).order_by(User.name).all()
    return render_template('admin_class_students.html', students=students, class_section=class_section)

@admin_bp.route('/temp_passwords')
def temp_passwords():
    passwords = db.session.query(TempPassword, User).join(User).filter(TempPassword.is_used == False).order_by(TempPassword.created_at.desc()).all()
    return render_template('admin_temp_passwords.html', temp_passwords=passwords)

@admin_bp.route('/toggle_user/<int:user_id>')
def toggle_user(user_id):
    user = User.query.get_or_404(user_id)
    if user.id != session['user_id']: user.is_active = not user.is_active; db.session.commit()
    return redirect(url_for('admin.users'))
@admin_bp.route('/delete_user/<int:user_id>', methods=['POST'])
def delete_user(user_id):
    user = User.query.get_or_404(user_id)
    if user.id != session['user_id']: TempPassword.query.filter_by(user_id=user.id).delete(); db.session.delete(user); db.session.commit()
    return redirect(url_for('admin.users'))
@admin_bp.route('/reset_password/<int:user_id>')
def reset_password(user_id):
    user = User.query.get_or_404(user_id)
    new_password = generate_random_password()
    user.password_hash, user.must_change_password = generate_password_hash(new_password), True
    db.session.add(TempPassword(user_id=user.id, temp_password=new_password))
    db.session.commit()
    return redirect(url_for('admin.users'))

#initialization
app.register_blueprint(admin_bp)
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        if not User.query.filter_by(username='admin').first():
            admin = User(username='admin', password_hash=generate_password_hash('Admin@123'), role='admin', name='Admin', must_change_password=False)
            db.session.add(admin)
            db.session.commit()
    app.run(host='0.0.0.0', port=5002, debug=True)