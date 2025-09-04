from flask import Flask, render_template, request, redirect, url_for, jsonify, make_response
import mysql.connector
from datetime import datetime, timedelta
import csv
from io import StringIO
import pytz
import jwt
import pyotp
from cryptography.fernet import Fernet
import bleach
import ssl
from functools import wraps
import qrcode
from io import BytesIO
import base64
import logging
from datetime import datetime, timezone, timedelta
import pytz

app = Flask(__name__)
app.secret_key = 'your_strong_secret_key'

# إعداد التسجيل
logging.basicConfig(filename='app.log', level=logging.DEBUG, 
                    format='%(asctime)s %(levelname)s: %(message)s')

# إعدادات التشفير
key = Fernet.generate_key()
cipher = Fernet(key)

# إعداد الاتصال بقاعدة البيانات
def get_db_connection():
    try:
        conn = mysql.connector.connect(
            host="localhost",
            user="root",
            password="",
            database="secure_health_db1"
        )
        logging.info("Database connection successful")
        return conn
    except mysql.connector.Error as err:
        logging.error(f"Database connection failed: {err}")
        raise

# دالة للتحقق من التوكن
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.cookies.get('token') or request.headers.get('Authorization')
        if not token:
            logging.warning("No token provided")
            return redirect(url_for('admin_doctor_login', error='Please login first'))
        try:
            if token.startswith('Bearer '):
                token = token.split(' ')[1]
            data = jwt.decode(token, app.secret_key, algorithms=["HS256"])
            request.user_id = data['user_id']
            request.role = data['role']
            request.full_name = data['full_name']
        except Exception as e:
            logging.error(f"Token decoding failed: {e}")
            return redirect(url_for('admin_doctor_login', error='Invalid or expired token'))
        return f(*args, **kwargs)
    return decorated

# معالجة خطأ 404
@app.errorhandler(404)
def not_found(e):
    logging.error(f"404 error: {str(e)}")
    return render_template('404.html', error=str(e)), 404

# صفحة تسجيل دخول المريض
@app.route('/', methods=['GET', 'POST'])
def index():
    error = request.args.get('error')
    if request.method == 'POST':
        username = bleach.clean(request.form.get('username', ''))
        password = bleach.clean(request.form.get('password', ''))
        logging.info(f"Patient login attempt for username: {username}")
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        
        cursor.execute("SELECT * FROM users WHERE username = %s AND password = %s AND is_active = 1 AND role = 'patient'", (username, password))
        user = cursor.fetchone()
        
        if user:
            token = jwt.encode({
                'user_id': user['id'],
                'role': user['role'],
                'full_name': user['full_name'],
                'exp': datetime.now(pytz.timezone('Africa/Cairo')) + timedelta(hours=1)
            }, app.secret_key, algorithm="HS256")
            
            cursor.execute("INSERT INTO logs (user_id, action, created_at) VALUES (%s, %s, %s)", 
                          (user['id'], f"Patient login success for {username}", pytz.timezone('Africa/Cairo').localize(datetime.now())))
            conn.commit()
            cursor.close()
            conn.close()
            
            response = make_response(redirect(url_for('patient')))
            response.set_cookie('token', token, httponly=True, secure=True)
            logging.info(f"Patient login successful for {username}")
            return response
        else:
            cursor.execute("INSERT INTO logs (user_id, action, created_at) VALUES (NULL, %s, %s)", 
                          (f"Patient login failed for {username}", pytz.timezone('Africa/Cairo').localize(datetime.now())))
            conn.commit()
            cursor.close()
            conn.close()
            error = "Invalid credentials or account disabled."
            logging.warning(f"Patient login failed for {username}")
    return render_template('index.html', error=error)

# جلب QR code بناءً على اسم المستخدم
@app.route('/get_qr', methods=['POST'])
def get_qr():
    username = bleach.clean(request.form.get('username', ''))
    logging.info(f"QR code request for username: {username}")
    
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT username, totp_secret FROM users WHERE username = %s AND role IN ('admin', 'doctor')", (username,))
        user = cursor.fetchone()
        cursor.close()
        conn.close()
        
        if not user or not user['totp_secret']:
            logging.warning(f"No user or TOTP secret found for username: {username}")
            return jsonify({'error': 'User not found or no 2FA secret available'}), 404
        
        totp_uri = pyotp.TOTP(user['totp_secret']).provisioning_uri(name=user['username'], issuer_name='Secure Health')
        logging.debug(f"TOTP URI generated: {totp_uri}")
        
        qr = qrcode.QRCode(version=1, box_size=10, border=5)
        qr.add_data(totp_uri)
        qr.make(fit=True)
        img = qr.make_image(fill='black', back_color='white')
        
        buffered = BytesIO()
        img.save(buffered)
        img_str = base64.b64encode(buffered.getvalue()).decode('utf-8')
        logging.info(f"QR code generated successfully for {username}")
        
        return jsonify({'qr_code': img_str})
    except Exception as e:
        logging.error(f"Error generating QR code for {username}: {str(e)}")
        return jsonify({'error': f'Failed to generate QR code: {str(e)}'}), 500

# صفحة تسجيل دخول الأدمن/الدكتور
@app.route('/admin_doctor_login', methods=['GET', 'POST'])
def admin_doctor_login():
    error = request.args.get('error')
    if request.method == 'POST':
        username = bleach.clean(request.form.get('username', ''))
        password = bleach.clean(request.form.get('password', ''))
        totp_code = bleach.clean(request.form.get('totp_code', ''))
        logging.info(f"Admin/Doctor login attempt for username: {username}")
        
        try:
            conn = get_db_connection()
            cursor = conn.cursor(dictionary=True)
            
            cursor.execute("SELECT * FROM users WHERE username = %s AND password = %s AND is_active = 1 AND role IN ('admin', 'doctor')", (username, password))
            user = cursor.fetchone()
            
            if user:
                totp = pyotp.TOTP(user['totp_secret'])
                if not totp.verify(totp_code):
                    cursor.close()
                    conn.close()
                    logging.warning(f"Invalid 2FA code for {username}")
                    return render_template('admin_doctor_login.html', error="Invalid 2FA code", username=username)
                
                token = jwt.encode({
                    'user_id': user['id'],
                    'role': user['role'],
                    'full_name': user['full_name'],
                    'exp': datetime.utcnow() + timedelta(hours=1)
                }, app.secret_key, algorithm="HS256")
                
                cursor.execute("INSERT INTO logs (user_id, action, created_at) VALUES (%s, %s, %s)", 
                              (user['id'], f"{user['role'].capitalize()} login success for {username}", pytz.timezone('Africa/Cairo').localize(datetime.now())))
                conn.commit()
                cursor.close()
                conn.close()
                
                response = make_response(redirect(url_for(user['role'])))
                response.set_cookie('token', token, httponly=True, secure=True)
                logging.info(f"Admin/Doctor login successful for {username}")
                return response
            else:
                cursor.execute("INSERT INTO logs (user_id, action, created_at) VALUES (NULL, %s, %s)", 
                              (f"Admin/Doctor login failed for {username}", pytz.timezone('Africa/Cairo').localize(datetime.now())))
                conn.commit()
                cursor.close()
                conn.close()
                error = "Invalid credentials or account disabled."
                logging.warning(f"Admin/Doctor login failed for {username}")
        except Exception as e:
            logging.error(f"Error during login for {username}: {str(e)}")
            error = f"Login error: {str(e)}"
    return render_template('admin_doctor_login.html', error=error)

# صفحة الأدمن
@app.route('/admin')
@token_required
def admin():
    if request.role != 'admin':
        logging.warning(f"Unauthorized access attempt to /admin by user ID {request.user_id}")
        return redirect(url_for('admin_doctor_login', error='Unauthorized access'))
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT * FROM users")
        users = cursor.fetchall()
        cursor.execute("SELECT a.*, u1.full_name AS patient_name, u2.full_name AS doctor_name FROM appointments a JOIN users u1 ON a.patient_id = u1.id JOIN users u2 ON a.doctor_id = u2.id")
        appointments = cursor.fetchall()
        cursor.execute("SELECT l.*, u.full_name, l.action_type FROM logs l LEFT JOIN users u ON l.user_id = u.id ORDER BY l.created_at DESC")
        logs = cursor.fetchall()
        cursor.execute("SELECT l.*, u.full_name FROM logs l LEFT JOIN users u ON l.user_id = u.id WHERE l.action_type = 'permission' ORDER BY l.created_at DESC")
        perm_logs = cursor.fetchall()
        cursor.execute("SELECT u.full_name, l1.created_at AS login_time, l2.created_at AS logout_time, TIMESTAMPDIFF(MINUTE, l1.created_at, l2.created_at) AS session_duration_minutes FROM logs l1 JOIN logs l2 ON l1.user_id = l2.user_id JOIN users u ON l1.user_id = u.id WHERE l1.action LIKE %s AND l2.action LIKE %s AND l1.created_at < l2.created_at ORDER BY l1.created_at", 
                      ('%login success%', '%Logged out%'))
        session_durations = cursor.fetchall()
        cursor.close()
        conn.close()
        
        error = request.args.get('error')
        if request.args.get('export_logs'):
            output = StringIO()
            writer = csv.writer(output)
            writer.writerow(['ID', 'User', 'Action', 'Type', 'Time'])
            for log in logs:
                writer.writerow([log['id'], log['full_name'] or 'N/A', log['action'], log['action_type'] or 'N/A', log['created_at']])
            output.seek(0)
            return output.getvalue(), 200, {'Content-Type': 'text/csv', 'Content-Disposition': 'attachment;filename="activity_logs.csv"'}
        
        if request.args.get('export_perm_logs'):
            output = StringIO()
            writer = csv.writer(output)
            writer.writerow(['ID', 'User', 'Action', 'Time'])
            for log in perm_logs:
                writer.writerow([log['id'], log['full_name'] or 'N/A', log['action'], log['created_at']])
            output.seek(0)
            return output.getvalue(), 200, {'Content-Type': 'text/csv', 'Content-Disposition': 'attachment;filename="perm_logs.csv"'}
        
        return render_template('admin.html', users=users, appointments=appointments, logs=logs, perm_logs=perm_logs, session_durations=session_durations, full_name=request.full_name, error=error)
    except Exception as e:
        logging.error(f"Error loading admin page: {str(e)}")
        return redirect(url_for('admin_doctor_login', error=f"Error: {str(e)}"))

# صفحة الدكتور
@app.route('/doctor')
@token_required
def doctor():
    if request.role != 'doctor':
        logging.warning(f"Unauthorized access attempt to /doctor by user ID {request.user_id}")
        return redirect(url_for('admin_doctor_login', error='Unauthorized access'))
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        doctor_id = request.user_id
        cursor.execute("SELECT mr.*, u.full_name FROM medical_records mr JOIN users u ON mr.patient_id = u.id WHERE mr.doctor_id = %s", (doctor_id,))
        records = cursor.fetchall()
        cursor.execute("SELECT a.*, u.full_name FROM appointments a JOIN users u ON a.patient_id = u.id WHERE a.doctor_id = %s", (doctor_id,))
        appointments = cursor.fetchall()
        cursor.execute("SELECT * FROM doctor_schedules WHERE doctor_id = %s", (doctor_id,))
        schedules = cursor.fetchall()
        cursor.execute("SELECT id, full_name FROM users WHERE role = 'patient'")
        patients = cursor.fetchall()
        cursor.close()
        conn.close()
        
        return render_template('doctor.html', records=records, appointments=appointments, schedules=schedules, patients=patients, full_name=request.full_name)
    except Exception as e:
        logging.error(f"Error loading doctor page: {str(e)}")
        return redirect(url_for('admin_doctor_login', error=f"Error: {str(e)}"))

# صفحة المريض
@app.route('/patient')
@token_required
def patient():
    if request.role != 'patient':
        logging.warning(f"Unauthorized access attempt to /patient by user ID {request.user_id}")
        return redirect(url_for('index', error='Unauthorized access'))
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        patient_id = request.user_id
        
        # Get medical records
        cursor.execute("""
            SELECT mr.*, u.full_name AS doctor_name
            FROM medical_records mr 
            JOIN users u ON mr.doctor_id = u.id 
            WHERE mr.patient_id = %s
        """, (patient_id,))
        records = cursor.fetchall()
        
        # Get appointments
        cursor.execute("""
            SELECT a.*, u.full_name AS doctor_name
            FROM appointments a
            JOIN users u ON a.doctor_id = u.id
            WHERE a.patient_id = %s
        """, (patient_id,))
        appointments = cursor.fetchall()
        
        # Get all doctors with specialty
        cursor.execute("""
            SELECT id, full_name, specialty 
            FROM users 
            WHERE role = 'doctor'
        """)
        doctors = cursor.fetchall()
        
        # Get distinct specialties from doctors
        cursor.execute("""
            SELECT DISTINCT specialty 
            FROM users 
            WHERE role = 'doctor' AND specialty IS NOT NULL AND specialty != ''
        """)
        specialties = [row['specialty'] for row in cursor.fetchall()]
        
        # Get user info
        cursor.execute("""
            SELECT full_name, email, phone, address, password 
            FROM users 
            WHERE id = %s
        """, (patient_id,))
        user_info = cursor.fetchone()
        
        cursor.close()
        conn.close()
        
        error = request.args.get('error', '')
        return render_template('patient.html', 
                               records=records, 
                               appointments=appointments, 
                               doctors=doctors, 
                               specialties=specialties,  # pass specialties here
                               user_info=user_info, 
                               full_name=request.full_name, 
                               error=error)
    except Exception as e:
        logging.error(f"Error loading patient page: {str(e)}")
        return redirect(url_for('index', error=f"Error: {str(e)}"))


# إضافة سجل طبي
@app.route('/add_record', methods=['POST'])
@token_required
def add_record():
    if request.role != 'doctor':
        logging.warning(f"Unauthorized access attempt to /add_record by user ID {request.user_id}")
        return redirect(url_for('admin_doctor_login', error='Unauthorized access'))
    patient_id = bleach.clean(request.form.get('patient_id', ''))
    diagnosis = cipher.encrypt(bleach.clean(request.form.get('diagnosis', '')).encode()).decode()
    prescription = cipher.encrypt(bleach.clean(request.form.get('prescription', '')).encode()).decode()
    doctor_id = request.user_id
    
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("INSERT INTO medical_records (patient_id, doctor_id, diagnosis, prescription, created_at) VALUES (%s, %s, %s, %s, %s)",
                      (patient_id, doctor_id, diagnosis, prescription, pytz.timezone('Africa/Cairo').localize(datetime.now())))
        cursor.execute("INSERT INTO logs (user_id, action, created_at) VALUES (%s, %s, %s)",
                      (doctor_id, f"Doctor added record for patient ID: {patient_id}", pytz.timezone('Africa/Cairo').localize(datetime.now())))
        conn.commit()
        cursor.close()
        conn.close()
        logging.info(f"Medical record added by doctor ID {doctor_id} for patient ID {patient_id}")
        return redirect(url_for('doctor'))
    except mysql.connector.Error as err:
        logging.error(f"Error adding medical record: {err}")
        return f"Error: {err}"

# إضافة مستخدم
@app.route('/add_user', methods=['POST'])
@token_required
def add_user():
    if request.role != 'admin':
        logging.warning(f"Unauthorized access attempt to /add_user by user ID {request.user_id}")
        return redirect(url_for('admin_doctor_login', error='Unauthorized access'))
    username = bleach.clean(request.form.get('username', ''))
    password = bleach.clean(request.form.get('password', ''))
    full_name = bleach.clean(request.form.get('full_name', ''))
    email = bleach.clean(request.form.get('email', ''))
    phone = bleach.clean(request.form.get('phone', ''))
    role = bleach.clean(request.form.get('role', ''))
    specialty = bleach.clean(request.form.get('specialty', '')) if role == 'doctor' else ''
    totp_secret = pyotp.random_base32() if role in ['admin', 'doctor'] else ''
    
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("INSERT INTO users (username, password, full_name, email, phone, role, specialty, totp_secret) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                      (username, password, full_name, email, phone, role, specialty, totp_secret))
        user_id = cursor.lastrowid
        
        # إضافة مواعيد الدكتور إذا كان الدور هو doctor
        if role == 'doctor':
            schedule_days = request.form.getlist('schedule_day[]')
            start_times = request.form.getlist('start_time[]')
            end_times = request.form.getlist('end_time[]')
            
            for day, start_time, end_time in zip(schedule_days, start_times, end_times):
                day = bleach.clean(day)
                start_time = bleach.clean(start_time)
                end_time = bleach.clean(end_time)
                if day and start_time and end_time:
                    cursor.execute("INSERT INTO doctor_schedules (doctor_id, day_of_week, start_time, end_time, created_at) VALUES (%s, %s, %s, %s, %s)",
                                  (user_id, day, start_time, end_time, pytz.timezone('Africa/Cairo').localize(datetime.now())))
        
        cursor.execute("INSERT INTO logs (user_id, action, created_at) VALUES (%s, %s, %s)",
                      (user_id, f"Admin added user: {username}", pytz.timezone('Africa/Cairo').localize(datetime.now())))
        conn.commit()
        cursor.close()
        conn.close()
        logging.info(f"User {username} added by admin")
        return redirect(url_for('admin'))
    except mysql.connector.Error as err:
        logging.error(f"Error adding user: {err}")
        return render_template('admin.html', error=f"Error: {err}")

# إلغاء موعد
@app.route('/cancel_appointment/<int:id>')
@token_required
def cancel_appointment(id):
    if request.role != 'patient':
        logging.warning(f"Unauthorized access attempt to /cancel_appointment by user ID {request.user_id}")
        return redirect(url_for('index', error='Unauthorized access'))
    patient_id = request.user_id
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("UPDATE appointments SET status = 'cancelled' WHERE id = %s AND patient_id = %s", (id, patient_id))
        cursor.execute("INSERT INTO logs (user_id, action, created_at) VALUES (%s, %s, %s)",
                      (patient_id, f"Patient cancelled appointment ID: {id}", pytz.timezone('Africa/Cairo').localize(datetime.now())))
        conn.commit()
        cursor.close()
        conn.close()
        logging.info(f"Appointment ID {id} cancelled by patient ID {patient_id}")
        return redirect(url_for('patient'))
    except mysql.connector.Error as err:
        logging.error(f"Error cancelling appointment: {err}")
        return f"Error: {err}"

# حجز موعد
@app.route('/book_appointment', methods=['POST'])
@token_required
def book_appointment():
    if request.role != 'patient':
        logging.warning(f"Unauthorized access attempt to /book_appointment by user ID {request.user_id}")
        return redirect(url_for('index', error='Unauthorized access'))
    patient_id = request.user_id
    doctor_id = bleach.clean(request.form.get('doctor_id', ''))
    appointment_date = bleach.clean(request.form.get('appointment_date', ''))
    
    if not appointment_date:
        logging.warning(f"Patient ID {patient_id} attempted to book appointment without date")
        return redirect(url_for('patient', error='Please select an appointment date and time.'))
    
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        appointment_datetime = pytz.timezone('Africa/Cairo').localize(datetime.strptime(appointment_date, '%Y-%m-%d %H:%M:%S'))
        cursor.execute("INSERT INTO appointments (patient_id, doctor_id, appointment_date) VALUES (%s, %s, %s)",
                      (patient_id, doctor_id, appointment_datetime))
        cursor.execute("INSERT INTO logs (user_id, action, created_at) VALUES (%s, %s, %s)",
                      (patient_id, f"Patient booked appointment with doctor ID: {doctor_id}", pytz.timezone('Africa/Cairo').localize(datetime.now())))
        conn.commit()
        cursor.close()
        conn.close()
        logging.info(f"Appointment booked by patient ID {patient_id} with doctor ID {doctor_id}")
        return redirect(url_for('patient'))
    except ValueError:
        logging.error(f"Invalid date format for appointment by patient ID {patient_id}")
        return redirect(url_for('patient', error='Invalid date format.'))
    except mysql.connector.Error as err:
        logging.error(f"Error booking appointment: {err}")
        return f"Error: {err}"

# جلب مواعيد الدكتور
@app.route('/get_schedules/<int:doctor_id>')
@token_required
def get_schedules(doctor_id):
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT * FROM doctor_schedules WHERE doctor_id = %s", (doctor_id,))
        schedules = cursor.fetchall()
        cursor.close()
        conn.close()
        
        result = []
        current_date = datetime.now(pytz.timezone('Africa/Cairo'))
        day_map = {'Monday': 1, 'Tuesday': 2, 'Wednesday': 3, 'Thursday': 4, 'Friday': 5, 'Saturday': 6, 'Sunday': 7}
        
        for schedule in schedules:
            day_of_week = day_map[schedule['day_of_week']]
            days_until = (day_of_week - current_date.isoweekday() + 7) % 7
            if days_until == 0:
                days_until = 7
            next_date = current_date + timedelta(days=days_until)
            start_time_str = str(schedule['start_time'])
            end_time_str = str(schedule['end_time'])
            try:
                hour, minute = map(int, start_time_str.split(':')[:2])
            except ValueError:
                hour, minute = 0, 0
            next_date = next_date.replace(hour=hour, minute=minute, second=0, microsecond=0, tzinfo=pytz.timezone('Africa/Cairo'))
            result.append({
                'day': schedule['day_of_week'],
                'date': next_date.strftime('%Y-%m-%d %H:%M:%S'),
                'time': f"{start_time_str} - {end_time_str}"
            })
        
        logging.info(f"Schedules retrieved for doctor ID {doctor_id}")
        return jsonify(result)
    except Exception as e:
        logging.error(f"Error retrieving schedules for doctor ID {doctor_id}: {str(e)}")
        return jsonify({'error': str(e)}), 500

# تسجيل الخروج
@app.route('/logout')
@token_required
def logout():
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("INSERT INTO logs (user_id, action, created_at) VALUES (%s, %s, %s)",
                      (request.user_id, 'Logged out', pytz.timezone('Africa/Cairo').localize(datetime.now())))
        conn.commit()
        cursor.close()
        conn.close()
        logging.info(f"User ID {request.user_id} logged out")
        response = make_response(redirect(url_for('index')))
        response.delete_cookie('token')
        return response
    except Exception as e:
        logging.error(f"Error during logout: {str(e)}")
        return redirect(url_for('index'))

# تبديل حالة المستخدم
@app.route('/toggle_user/<int:id>/<action>')
@token_required
def toggle_user(id, action):
    if request.role != 'admin':
        logging.warning(f"Unauthorized access attempt to /toggle_user by user ID {request.user_id}")
        return redirect(url_for('admin_doctor_login', error='Unauthorized access'))
    admin_id = request.user_id
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        if action == 'disable':
            cursor.execute("UPDATE users SET is_active = 0 WHERE id = %s", (id,))
            log_action = f"Disabled user ID: {id}"
        elif action == 'enable':
            cursor.execute("UPDATE users SET is_active = 1 WHERE id = %s", (id,))
            log_action = f"Enabled user ID: {id}"
        else:
            cursor.close()
            conn.close()
            logging.warning(f"Invalid action {action} for user ID {id}")
            return redirect(url_for('admin'))
        cursor.execute("INSERT INTO logs (user_id, action, action_type, created_at) VALUES (%s, %s, %s, %s)",
                      (admin_id, log_action, 'permission', pytz.timezone('Africa/Cairo').localize(datetime.now())))
        conn.commit()
        cursor.close()
        conn.close()
        logging.info(f"User ID {id} {action}d by admin ID {admin_id}")
        return redirect(url_for('admin'))
    except mysql.connector.Error as err:
        logging.error(f"Error toggling user: {err}")
        return f"Error: {err}"

# تحديث بيانات المريض
@app.route('/update_info', methods=['POST'])
@token_required
def update_info():
    if request.role != 'patient':
        logging.warning(f"Unauthorized access attempt to /update_info by user ID {request.user_id}")
        return redirect(url_for('index', error='Unauthorized access'))
    user_id = request.user_id
    full_name = bleach.clean(request.form.get('full_name', ''))
    email = bleach.clean(request.form.get('email', ''))
    phone = bleach.clean(request.form.get('phone', ''))
    address = bleach.clean(request.form.get('address', ''))
    current_password = bleach.clean(request.form.get('current_password', ''))
    new_password = bleach.clean(request.form.get('new_password', ''))
    
    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute("SELECT password FROM users WHERE id = %s", (user_id,))
        user = cursor.fetchone()
        
        if user['password'] == current_password:
            update_query = "UPDATE users SET full_name = %s, email = %s, phone = %s, address = %s"
            params = [full_name, email, phone, address]
            if new_password:
                update_query += ", password = %s"
                params.append(new_password)
            update_query += " WHERE id = %s"
            params.append(user_id)
            cursor.execute(update_query, params)
            cursor.execute("INSERT INTO logs (user_id, action, created_at) VALUES (%s, %s, %s)",
                          (user_id, 'Updated all personal information', pytz.timezone('Africa/Cairo').localize(datetime.now())))
            conn.commit()
            cursor.close()
            conn.close()
            logging.info(f"User ID {user_id} updated personal information")
            return redirect(url_for('patient'))
        else:
            cursor.close()
            conn.close()
            logging.warning(f"Invalid current password for user ID {user_id}")
            return redirect(url_for('patient', error='Current password is incorrect.'))
    except Exception as e:
        logging.error(f"Error updating user info for user ID {user_id}: {str(e)}")
        return redirect(url_for('patient', error=f"Error: {str(e)}"))

# صفحة التسجيل
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = bleach.clean(request.form.get('username', ''))
        password = bleach.clean(request.form.get('password', ''))
        full_name = bleach.clean(request.form.get('full_name', ''))
        email = bleach.clean(request.form.get('email', ''))
        phone = bleach.clean(request.form.get('phone', ''))
        role = 'patient'
        totp_secret = ''
        
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute("INSERT INTO users (username, password, full_name, email, phone, role, totp_secret) VALUES (%s, %s, %s, %s, %s, %s, %s)",
                          (username, password, full_name, email, phone, role, totp_secret))
            user_id = cursor.lastrowid
            cursor.execute("INSERT INTO logs (user_id, action, created_at) VALUES (%s, %s, %s)",
                          (user_id, f"New patient registered: {username}", pytz.timezone('Africa/Cairo').localize(datetime.now())))
            conn.commit()
            cursor.close()
            conn.close()
            logging.info(f"New patient registered: {username}")
            return redirect(url_for('index'))
        except mysql.connector.Error as err:
            logging.error(f"Error registering user: {err}")
            return render_template('register.html', error=f"Error: {err}")
    return render_template('register.html')

# تشغيل التطبيق مع HTTPS
if __name__ == '__main__':
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile='server.crt', keyfile='server.key')
    app.run(debug=True, ssl_context=context)
