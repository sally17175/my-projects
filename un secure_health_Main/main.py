from flask import Flask, render_template, request, redirect, url_for, session, jsonify
import mysql.connector
from datetime import datetime, timedelta
import csv
from io import StringIO
import pytz

app = Flask(__name__)
app.secret_key = 'your_secret_key'  # غيريها لمفتاح سري قوي

# إعداد الاتصال بقاعدة البيانات
def get_db_connection():
    return mysql.connector.connect(
        host="localhost",
        user="root",
        password="",
        database="secure_health_db"
    )

# صفحة تسجيل الدخول (index.php)
@app.route('/', methods=['GET', 'POST'])
def index():
    cairo_tz = pytz.timezone('Africa/Cairo')
    if 'user_id' in session:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        # تحقق من وجود المستخدم
        cursor.execute(f"SELECT id FROM users WHERE id = {session['user_id']}")
        user = cursor.fetchone()
        if user:
            cursor.execute(f"INSERT INTO logs (user_id, action, created_at) VALUES ({session['user_id']}, 'Logged out due to new login attempt', %s)", (cairo_tz.localize(datetime.now()),))
            conn.commit()
        cursor.close()
        conn.close()
        session.clear()

    error = None
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        # استعلام غير آمن (ثغرة SQL Injection)
        cursor.execute(f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}' AND is_active = 1")
        user = cursor.fetchone()
        log_action = f"Login attempt for username: {username}"
        if user:
            log_action += " - Success"
            session['user_id'] = user['id']
            session['role'] = user['role']
            session['full_name'] = user['full_name']
            cursor.execute(f"INSERT INTO logs (user_id, action, created_at) VALUES ({user['id']}, '{log_action}', %s)", (cairo_tz.localize(datetime.now()),))
            conn.commit()
            cursor.close()
            conn.close()
            if user['role'] == 'admin':
                return redirect(url_for('admin'))
            elif user['role'] == 'doctor':
                return redirect(url_for('doctor'))
            else:
                return redirect(url_for('patient'))
        else:
            log_action += " - Failed"
            cursor.execute(f"INSERT INTO logs (user_id, action, created_at) VALUES (NULL, '{log_action}', %s)", (cairo_tz.localize(datetime.now()),))
            conn.commit()
            cursor.close()
            conn.close()
            error = "Invalid credentials or account disabled."
    return render_template('index.html', error=error)

# صفحة تسجيل المستخدم (process_register.php)
@app.route('/register', methods=['GET', 'POST'])
def register():
    cairo_tz = pytz.timezone('Africa/Cairo')
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        full_name = request.form.get('full_name', '')
        email = request.form.get('email', '')
        phone = request.form.get('phone', '')
        role = 'patient'
        conn = get_db_connection()
        cursor = conn.cursor()
        try:
            # إدخال غير آمن (ثغرة XSS وSQL Injection)
            cursor.execute(f"INSERT INTO users (username, password, full_name, email, phone, role) VALUES ('{username}', '{password}', '{full_name}', '{email}', '{phone}', '{role}')")
            user_id = cursor.lastrowid
            cursor.execute(f"INSERT INTO logs (user_id, action, created_at) VALUES ({user_id}, 'New patient registered: {username}', %s)", (cairo_tz.localize(datetime.now()),))
            conn.commit()
            return redirect(url_for('index'))
        except mysql.connector.Error as err:
            cursor.close()
            conn.close()
            return f"Error: {err}"
        finally:
            cursor.close()
            conn.close()
    return render_template('register.html')

# صفحة الأدمن (admin.php)
@app.route('/admin')
def admin():
    if 'role' not in session or session['role'] != 'admin':
        return redirect(url_for('index'))
    
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT * FROM users")
    users = cursor.fetchall()
    cursor.execute("SELECT a.*, u1.full_name AS patient_name, u2.full_name AS doctor_name FROM appointments a JOIN users u1 ON a.patient_id = u1.id JOIN users u2 ON a.doctor_id = u2.id")
    appointments = cursor.fetchall()
    cursor.execute("SELECT l.*, u.full_name, l.action_type FROM logs l JOIN users u ON l.user_id = u.id ORDER BY l.created_at DESC")
    logs = cursor.fetchall()
    cursor.execute("SELECT l.*, u.full_name FROM logs l JOIN users u ON l.user_id = u.id WHERE l.action_type = 'permission' ORDER BY l.created_at DESC")
    perm_logs = cursor.fetchall()
    cursor.execute("SELECT u.full_name, l1.created_at AS login_time, l2.created_at AS logout_time, TIMESTAMPDIFF(MINUTE, l1.created_at, l2.created_at) AS session_duration_minutes FROM logs l1 JOIN logs l2 ON l1.user_id = l2.user_id JOIN users u ON l1.user_id = u.id WHERE l1.action LIKE '%Login attempt% - Success' AND l2.action LIKE '%Logged out%' AND l1.created_at < l2.created_at ORDER BY l1.created_at")
    session_durations = cursor.fetchall()
    cursor.close()
    conn.close()
    
    if request.args.get('export_logs'):
        output = StringIO()
        writer = csv.writer(output)
        writer.writerow(['ID', 'User', 'Action', 'Type', 'Time'])
        for log in logs:
            writer.writerow([log['id'], log['full_name'], log['action'], log['action_type'] or 'N/A', log['created_at']])
        output.seek(0)
        return output.getvalue(), 200, {'Content-Type': 'text/csv', 'Content-Disposition': 'attachment;filename="activity_logs.csv"'}
    
    if request.args.get('export_perm_logs'):
        output = StringIO()
        writer = csv.writer(output)
        writer.writerow(['ID', 'User', 'Action', 'Time'])
        for log in perm_logs:
            writer.writerow([log['id'], log['full_name'], log['action'], log['created_at']])
        output.seek(0)
        return output.getvalue(), 200, {'Content-Type': 'text/csv', 'Content-Disposition': 'attachment;filename="perm_logs.csv"'}
    
    return render_template('admin.html', users=users, appointments=appointments, logs=logs, perm_logs=perm_logs, session_durations=session_durations, full_name=session['full_name'])

# صفحة الدكتور (doctor.php)
@app.route('/doctor')
def doctor():
    if 'role' not in session or session['role'] != 'doctor':
        return redirect(url_for('index'))
    
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    doctor_id = session['user_id']
    cursor.execute(f"SELECT mr.*, u.full_name FROM medical_records mr JOIN users u ON mr.patient_id = u.id WHERE mr.doctor_id = {doctor_id}")
    records = cursor.fetchall()
    cursor.execute(f"SELECT a.*, u.full_name FROM appointments a JOIN users u ON a.patient_id = u.id WHERE a.doctor_id = {doctor_id}")
    appointments = cursor.fetchall()
    cursor.execute(f"SELECT * FROM doctor_schedules WHERE doctor_id = {doctor_id}")
    schedules = cursor.fetchall()
    cursor.execute("SELECT id, full_name FROM users WHERE role = 'patient'")
    patients = cursor.fetchall()
    cursor.close()
    conn.close()
    
    return render_template('doctor.html', records=records, appointments=appointments, schedules=schedules, patients=patients, full_name=session['full_name'])

# صفحة المريض (patient.php)
@app.route('/patient')
def patient():
    if 'role' not in session or session['role'] != 'patient':
        return redirect(url_for('index'))
    
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    patient_id = session['user_id']
    cursor.execute(f"SELECT mr.*, u.full_name AS doctor_name FROM medical_records mr JOIN users u ON mr.doctor_id = u.id WHERE mr.patient_id = {patient_id}")
    records = cursor.fetchall()
    cursor.execute(f"SELECT a.*, u.full_name AS doctor_name FROM appointments a JOIN users u ON a.doctor_id = u.id WHERE a.patient_id = {patient_id}")
    appointments = cursor.fetchall()
    cursor.execute("SELECT id, full_name, specialty FROM users WHERE role = 'doctor'")
    doctors = cursor.fetchall()
    cursor.execute(f"SELECT full_name, email, phone, address, password FROM users WHERE id = {patient_id}")
    user_info = cursor.fetchone()
    cursor.close()
    conn.close()
    
    error = request.args.get('error', '')
    return render_template('patient.html', records=records, appointments=appointments, doctors=doctors, user_info=user_info, full_name=session['full_name'], error=error)

# إضافة سجل طبي (add_record.php)
@app.route('/add_record', methods=['POST'])
def add_record():
    cairo_tz = pytz.timezone('Africa/Cairo')
    if 'role' not in session or session['role'] != 'doctor':
        return redirect(url_for('index'))
    
    patient_id = request.form.get('patient_id', '')
    diagnosis = request.form.get('diagnosis', '')
    prescription = request.form.get('prescription', '')
    doctor_id = session['user_id']
    
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        # إدخال غير آمن (ثغرة XSS)
        cursor.execute(f"INSERT INTO medical_records (patient_id, doctor_id, diagnosis, prescription, created_at) VALUES ({patient_id}, {doctor_id}, '{diagnosis}', '{prescription}', %s)", (cairo_tz.localize(datetime.now()),))
        cursor.execute(f"INSERT INTO logs (user_id, action, created_at) VALUES ({doctor_id}, 'Doctor added record for patient ID: {patient_id}', %s)", (cairo_tz.localize(datetime.now()),))
        conn.commit()
        return redirect(url_for('doctor'))
    except mysql.connector.Error as err:
        return f"Error: {err}"
    finally:
        cursor.close()
        conn.close()

# إضافة مستخدم (add_user.php)
@app.route('/add_user', methods=['POST'])
def add_user():
    cairo_tz = pytz.timezone('Africa/Cairo')
    if 'role' not in session or session['role'] != 'admin':
        return redirect(url_for('index'))
    
    username = request.form.get('username', '')
    password = request.form.get('password', '')
    full_name = request.form.get('full_name', '')
    email = request.form.get('email', '')
    phone = request.form.get('phone', '')
    role = request.form.get('role', '')
    
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        # إدخال غير آمن (ثغرة XSS وSQL Injection)
        cursor.execute(f"INSERT INTO users (username, password, full_name, email, phone, role) VALUES ('{username}', '{password}', '{full_name}', '{email}', '{phone}', '{role}')")
        user_id = cursor.lastrowid
        cursor.execute(f"INSERT INTO logs (user_id, action, created_at) VALUES ({user_id}, 'Admin added user: {username}', %s)", (cairo_tz.localize(datetime.now()),))
        conn.commit()
        return redirect(url_for('admin'))
    except mysql.connector.Error as err:
        return f"Error: {err}"
    finally:
        cursor.close()
        conn.close()

# إلغاء موعد (cancel_appointment.php)
@app.route('/cancel_appointment/<int:id>')
def cancel_appointment(id):
    cairo_tz = pytz.timezone('Africa/Cairo')
    if 'role' not in session or session['role'] != 'patient':
        return redirect(url_for('index'))
    
    patient_id = session['user_id']
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        # تحديث غير آمن
        cursor.execute(f"UPDATE appointments SET status = 'cancelled' WHERE id = {id} AND patient_id = {patient_id}")
        cursor.execute(f"INSERT INTO logs (user_id, action, created_at) VALUES ({patient_id}, 'Patient cancelled appointment ID: {id}', %s)", (cairo_tz.localize(datetime.now()),))
        conn.commit()
        return redirect(url_for('patient'))
    except mysql.connector.Error as err:
        return f"Error: {err}"
    finally:
        cursor.close()
        conn.close()

# حجز موعد (book_appointment.php)
@app.route('/book_appointment', methods=['POST'])
def book_appointment():
    cairo_tz = pytz.timezone('Africa/Cairo')
    if 'role' not in session or session['role'] != 'patient':
        return redirect(url_for('index'))
    
    patient_id = session['user_id']
    doctor_id = request.form.get('doctor_id', '')
    appointment_date = request.form.get('appointment_date', '')
    
    # التحقق من إن appointment_date مش فاضية
    if not appointment_date:
        return redirect(url_for('patient', error='Please select an appointment date and time.'))

    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        # تحويل appointment_date إلى datetime مع توقيت القاهرة
        appointment_datetime = cairo_tz.localize(datetime.strptime(appointment_date, '%Y-%m-%d %H:%M:%S'))
        cursor.execute(f"INSERT INTO appointments (patient_id, doctor_id, appointment_date) VALUES ({patient_id}, {doctor_id}, %s)", (appointment_datetime,))
        cursor.execute(f"INSERT INTO logs (user_id, action, created_at) VALUES ({patient_id}, 'Patient booked appointment with doctor ID: {doctor_id}', %s)", (cairo_tz.localize(datetime.now()),))
        conn.commit()
        return redirect(url_for('patient'))
    except ValueError:
        # لو الصيغة غلط، نرجع خطأ للمستخدم
        return redirect(url_for('patient', error='Invalid date format. Please select a valid date and time.'))
    except mysql.connector.Error as err:
        return f"Error: {err}"
    finally:
        cursor.close()
        conn.close()

# جلب مواعيد الدكتور (get_schedules.php)
@app.route('/get_schedules/<int:doctor_id>')
def get_schedules(doctor_id):
    cairo_tz = pytz.timezone('Africa/Cairo')
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(f"SELECT * FROM doctor_schedules WHERE doctor_id = {doctor_id}")
    schedules = cursor.fetchall()
    cursor.close()
    conn.close()
    
    result = []
    current_date = datetime.now(cairo_tz)
    day_map = {'Monday': 1, 'Tuesday': 2, 'Wednesday': 3, 'Thursday': 4, 'Friday': 5, 'Saturday': 6, 'Sunday': 7}
    
    for schedule in schedules:
        day_of_week = day_map[schedule['day_of_week']]
        # حساب عدد الأيام حتى اليوم المطلوب
        days_until = (day_of_week - current_date.isoweekday() + 7) % 7
        if days_until == 0:
            days_until = 7  # لو اليوم هو نفس اليوم، نختار الأسبوع الجاي
        next_date = current_date + timedelta(days=days_until)
        start_time_str = str(schedule['start_time'])
        # التحقق من صيغة start_time
        try:
            hour, minute = map(int, start_time_str.split(':')[:2]) if ':' in start_time_str else (0, 0)
        except ValueError:
            hour, minute = 0, 0
        next_date = next_date.replace(hour=hour, minute=minute, second=0, microsecond=0, tzinfo=cairo_tz)
        result.append({
            'day': schedule['day_of_week'],
            'date': next_date.strftime('%Y-%m-%d %H:%M:%S'),
            'time': start_time_str
        })
    
    return jsonify(result)

# تسجيل الخروج (logout.php)
@app.route('/logout')
def logout():
    cairo_tz = pytz.timezone('Africa/Cairo')
    if 'user_id' in session:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute(f"SELECT id FROM users WHERE id = {session['user_id']}")
        user = cursor.fetchone()
        if user:
            cursor.execute(f"INSERT INTO logs (user_id, action, created_at) VALUES ({session['user_id']}, 'Logged out', %s)", (cairo_tz.localize(datetime.now()),))
            conn.commit()
        cursor.close()
        conn.close()
    session.clear()
    return redirect(url_for('index'))

# تبديل حالة المستخدم (toggle_user.php)
@app.route('/toggle_user/<int:id>/<action>')
def toggle_user(id, action):
    cairo_tz = pytz.timezone('Africa/Cairo')
    if 'role' not in session or session['role'] != 'admin':
        return redirect(url_for('index'))
    
    conn = get_db_connection()
    cursor = conn.cursor()
    admin_id = session['user_id']
    try:
        if action == 'disable':
            cursor.execute(f"UPDATE users SET is_active = 0 WHERE id = {id}")
            log_action = f"Disabled user ID: {id}"
        elif action == 'enable':
            cursor.execute(f"UPDATE users SET is_active = 1 WHERE id = {id}")
            log_action = f"Enabled user ID: {id}"
        else:
            return redirect(url_for('admin'))
        cursor.execute(f"INSERT INTO logs (user_id, action, action_type, created_at) VALUES ({admin_id}, '{log_action}', 'permission', %s)", (cairo_tz.localize(datetime.now()),))
        conn.commit()
    except mysql.connector.Error as err:
        return f"Error: {err}"
    finally:
        cursor.close()
        conn.close()
    return redirect(url_for('admin'))

# تحديث بيانات المريض (update_info.php)
@app.route('/update_info', methods=['POST'])
def update_info():
    cairo_tz = pytz.timezone('Africa/Cairo')
    if 'role' not in session or session['role'] != 'patient':
        return redirect(url_for('index'))
    
    user_id = session['user_id']
    full_name = request.form.get('full_name', '')
    email = request.form.get('email', '')
    phone = request.form.get('phone', '')
    address = request.form.get('address', '')
    current_password = request.form.get('current_password', '')
    new_password = request.form.get('new_password', '')
    
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute(f"SELECT password FROM users WHERE id = {user_id}")
    user = cursor.fetchone()
    
    if user['password'] == current_password:
        update_query = f"UPDATE users SET full_name = '{full_name}', email = '{email}', phone = '{phone}', address = '{address}'"
        if new_password:
            update_query += f", password = '{new_password}'"
        update_query += f" WHERE id = {user_id}"
        cursor.execute(update_query)
        if session['full_name'] != full_name:
            session['full_name'] = full_name
        cursor.execute(f"INSERT INTO logs (user_id, action, created_at) VALUES ({user_id}, 'Updated all personal information', %s)", (cairo_tz.localize(datetime.now()),))
        conn.commit()
        cursor.close()
        conn.close()
        return redirect(url_for('patient'))
    else:
        cursor.close()
        conn.close()
        return redirect(url_for('patient', error='Current password is incorrect.'))

if __name__ == '__main__':
    app.run(debug=True)
