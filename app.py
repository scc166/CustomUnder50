import sqlite3
import os
from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from itsdangerous import URLSafeTimedSerializer # NEW: Handles the secure tokens

app = Flask(__name__)
app.secret_key = 'custom_secret_key_123'
app.config['UPLOAD_FOLDER'] = 'static/uploads'
app.config['PRODUCT_FOLDER'] = 'static/products'

# Token Generator for Password Resets
serializer = URLSafeTimedSerializer(app.secret_key)

# --- DATABASE SETUP ---
def init_db():
    conn = sqlite3.connect('store.db')
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS users 
                 (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE, password TEXT, is_admin INTEGER DEFAULT 0)''')
    c.execute('''CREATE TABLE IF NOT EXISTS products 
                 (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, price REAL, desc TEXT, image TEXT)''')
    conn.commit()
    conn.close()

init_db()

def get_db_connection():
    conn = sqlite3.connect('store.db')
    conn.row_factory = sqlite3.Row
    return conn

# --- ROUTES ---

@app.route('/')
def home():
    conn = get_db_connection()
    products = conn.execute('SELECT * FROM products').fetchall()
    conn.close()
    return render_template('index.html', products=products)

@app.route('/product/<int:product_id>')
def product_detail(product_id):
    conn = get_db_connection()
    product = conn.execute('SELECT * FROM products WHERE id = ?', (product_id,)).fetchone()
    conn.close()
    return render_template('product.html', product=product)

@app.route('/customize', methods=['POST'])
def customize_item():
    if 'user_id' not in session:
        flash("Please Login or Signup to customize and add to cart.", "error")
        return redirect(url_for('login'))
    flash("Item added to cart successfully!", "success")
    return redirect(url_for('home'))

# --- AUTHENTICATION & PASSWORD RESET ---

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']
        hashed_password = generate_password_hash(password)
        
        try:
            conn = get_db_connection()
            user_count = conn.execute('SELECT COUNT(*) FROM users').fetchone()[0]
            is_admin = 1 if user_count == 0 else 0
            
            conn.execute('INSERT INTO users (email, password, is_admin) VALUES (?, ?, ?)', 
                         (email, hashed_password, is_admin))
            conn.commit()
            conn.close()
            flash("Account created! Please login.", "success")
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            flash("Email already exists.", "error")
            
    return render_template('signup.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']
        
        conn = get_db_connection()
        user = conn.execute('SELECT * FROM users WHERE email = ?', (email,)).fetchone()
        conn.close()
        
        if user and check_password_hash(user['password'], password):
            session['user_id'] = user['id']
            session['user'] = user['email']
            session['is_admin'] = user['is_admin']
            return redirect(url_for('home'))
        else:
            flash("Invalid email or password.", "error")
            
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('home'))

# --- FORGOT PASSWORD LOGIC ---

@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form['email']
        
        conn = get_db_connection()
        user = conn.execute('SELECT * FROM users WHERE email = ?', (email,)).fetchone()
        conn.close()
        
        if user:
            # Generate a secure token
            token = serializer.dumps(email, salt='recover-key')
            
            # Create the link
            link = url_for('reset_with_token', token=token, _external=True)
            
            # ---------------------------------------------------------
            # SIMULATE EMAIL SENDING (Prints to Terminal)
            # ---------------------------------------------------------
            print(f"\n\n[EMAIL SIMULATION] Reset Link for {email}: {link}\n\n")
            # ---------------------------------------------------------
            
            flash("A reset link has been sent to your email (Check Terminal).", "success")
            return redirect(url_for('login'))
        else:
            flash("Email not found.", "error")
            
    return render_template('forgot_password.html')

@app.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_with_token(token):
    try:
        # Verify token (Expires in 1 hour / 3600 seconds)
        email = serializer.loads(token, salt='recover-key', max_age=3600)
    except:
        flash("The reset link is invalid or has expired.", "error")
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        new_password = request.form['password']
        hashed_password = generate_password_hash(new_password)
        
        conn = get_db_connection()
        conn.execute('UPDATE users SET password = ? WHERE email = ?', (hashed_password, email))
        conn.commit()
        conn.close()
        
        flash("Password updated successfully! You can now login.", "success")
        return redirect(url_for('login'))
        
    return render_template('reset_password.html', token=token)

# --- ADMIN PANEL ---

@app.route('/admin', methods=['GET', 'POST'])
def admin_panel():
    if not session.get('is_admin'):
        flash("Access Denied.", "error")
        return redirect(url_for('home'))

    conn = get_db_connection()
    if request.method == 'POST':
        name = request.form['name']
        price = request.form['price']
        desc = request.form['desc']
        file = request.files['image']
        
        if file:
            filename = secure_filename(file.filename)
            if not os.path.exists(app.config['PRODUCT_FOLDER']):
                os.makedirs(app.config['PRODUCT_FOLDER'])
            file_path = os.path.join(app.config['PRODUCT_FOLDER'], filename)
            file.save(file_path)
            db_image_path = '/' + file_path.replace('\\', '/')
            conn.execute('INSERT INTO products (name, price, desc, image) VALUES (?, ?, ?, ?)',
                         (name, price, desc, db_image_path))
            conn.commit()
            flash("Product Added Successfully!", "success")

    users = conn.execute('SELECT * FROM users').fetchall()
    products = conn.execute('SELECT * FROM products').fetchall()
    conn.close()
    return render_template('admin.html', users=users, products=products)

if __name__ == '__main__':
    if not os.path.exists(app.config['UPLOAD_FOLDER']): os.makedirs(app.config['UPLOAD_FOLDER'])
    if not os.path.exists(app.config['PRODUCT_FOLDER']): os.makedirs(app.config['PRODUCT_FOLDER'])
    app.run(debug=True)