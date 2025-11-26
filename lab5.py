from flask import Flask, render_template, request, redirect
import psycopg2
from psycopg2.extras import RealDictCursor
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config['SECRET_KEY'] = 'simple-secret-key'

def db_connect():
    conn = psycopg2.connect(
        host="localhost",
        port="5432",
        database="LAB5",
        user="postgres",
        password="postgres"
    )
    cur = conn.cursor(cursor_factory=RealDictCursor)
    return conn, cur

def db_close(conn, cur, commit=False):
    if commit:
        conn.commit()
    cur.close()
    conn.close()

# Инициализация Flask-Login
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

class User(UserMixin):
    def __init__(self, id, email, password, name):
        self.id = id
        self.email = email
        self.password = password
        self.name = name

# При каждом запросе Flask-Login будет вызывать эту функцию с user_id из сессии
@login_manager.user_loader
def load_user(user_id):
    conn, cur = db_connect()
    cur.execute("SELECT * FROM users WHERE id = %s;", (user_id,))
    user_data = cur.fetchone()
    db_close(conn, cur)
    
    if user_data:
        return User(
            id=user_data['id'],
            email=user_data['email'],
            password=user_data['password'],
            name=user_data['name']
        )
    return None

# Главная страница
@app.route('/')
def index():
    if current_user.is_authenticated:
        return render_template('index.html', 
                             user_name=current_user.name,
                             lab_title="Разработка механизмов аутентификации и авторизации",
                             lab_description="Лабораторная работа по созданию системы регистрации и авторизации на Flask")
    else:
        return redirect('/login')

# Страница входа (GET)
@app.route('/login', methods=['GET'])
def login_page():
    return render_template('login.html')

# Обработка входа (POST)
@app.route('/login', methods=['POST'])
def login():
    email = request.form.get('email')
    password = request.form.get('password')

    # Проверка обязательных полей
    if not email or not password:
        return render_template('login.html', error="Все поля обязательны для заполнения")

    conn, cur = db_connect()

    # Поиск пользователя по email
    cur.execute("SELECT * FROM users WHERE email = %s;", (email,))
    user_data = cur.fetchone()

    if not user_data:
        db_close(conn, cur)
        return render_template('login.html', error="Пользователь не найден")

    # Проверка пароля с хешированием
    if not check_password_hash(user_data['password'], password):
        db_close(conn, cur)
        return render_template('login.html', error="Неверный пароль")

    # Создание объекта пользователя и вход
    user = User(
        id=user_data['id'],
        email=user_data['email'],
        password=user_data['password'],
        name=user_data['name']
    )
    
    # Создание сессии для входа пользователя
    login_user(user)
    db_close(conn, cur)
    return redirect('/')

# Страница регистрации (GET)
@app.route('/signup', methods=['GET'])
def signup_page():
    return render_template('signup.html')

# Обработка регистрации (POST)
@app.route('/signup', methods=['POST'])
def signup():
    name = request.form.get('name')
    email = request.form.get('email')
    password = request.form.get('password')

    # Проверка обязательных полей
    if not name or not email or not password:
        return render_template('signup.html', error="Все поля обязательны для заполнения")

    conn, cur = db_connect()

    # Проверка существования пользователя
    cur.execute("SELECT * FROM users WHERE email = %s;", (email,))
    existing_user = cur.fetchone()

    if existing_user:
        db_close(conn, cur)
        return render_template('signup.html', error="Пользователь с таким email уже существует")

    # Хеширование пароля и создание пользователя
    hashed_password = generate_password_hash(password)
    
    cur.execute(
        "INSERT INTO users (name, email, password) VALUES (%s, %s, %s);",
        (name, email, hashed_password)
    )
    
    db_close(conn, cur, commit=True)
    return render_template('login.html', success="Регистрация успешна! Теперь вы можете войти.")

# Выход
@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect('/login')

if __name__ == '__main__':
    app.run(debug=True)
