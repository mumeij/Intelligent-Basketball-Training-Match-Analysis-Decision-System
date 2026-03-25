from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from flask_cors import CORS
import mysql.connector
from mysql.connector import Error
import bcrypt
import jwt
import datetime
from functools import wraps

app = Flask(__name__)
app.secret_key = 'your-secret-key-here'  # 生产环境中请使用强密钥
CORS(app)

# 数据库配置
db_config = {
    'host': 'localhost',
    'user': 'root',  # 替换为您的MySQL用户名
    'password': '123456',  # 替换为您的MySQL密码
    'database': 'basketball_system'
}


def get_db_connection():
    """获取数据库连接"""
    try:
        connection = mysql.connector.connect(**db_config)
        return connection
    except Error as e:
        print(f"数据库连接错误: {e}")
        return None


def token_required(f):
    """Token验证装饰器"""

    @wraps(f)
    def decorated(*args, **kwargs):
        token = session.get('token')
        if not token:
            return jsonify({'message': 'Token缺失'}), 401

        try:
            data = jwt.decode(token, app.secret_key, algorithms=['HS256'])
            current_user = data['user']
        except:
            return jsonify({'message': 'Token无效'}), 401

        return f(current_user, *args, **kwargs)

    return decorated


@app.route('/')
def index():
    """主页面"""
    return render_template('login.html')


@app.route('/dashboard')
def dashboard():
    """仪表板页面"""
    return render_template('dashboard.html')


# 新增：直接提供 index.html 的路由
@app.route('/main')
def main_system():
    """主系统页面"""
    return render_template('index.html')


@app.route('/api/register', methods=['POST'])
def register():
    """用户注册API"""
    try:
        data = request.get_json()
        username = data.get('username')
        email = data.get('email')
        password = data.get('password')
        full_name = data.get('full_name')
        role = data.get('role', 'coach')
        team_name = data.get('team_name', '')

        # 验证必填字段
        if not all([username, email, password]):
            return jsonify({'success': False, 'message': '请填写所有必填字段'})

        # 密码加密
        password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

        connection = get_db_connection()
        if connection:
            cursor = connection.cursor()

            # 检查用户名和邮箱是否已存在
            cursor.execute("SELECT id FROM users WHERE username = %s OR email = %s", (username, email))
            if cursor.fetchone():
                return jsonify({'success': False, 'message': '用户名或邮箱已存在'})

            # 插入新用户
            cursor.execute("""
                INSERT INTO users (username, email, password_hash, full_name, role, team_name)
                VALUES (%s, %s, %s, %s, %s, %s)
            """, (username, email, password_hash, full_name, role, team_name))

            connection.commit()
            cursor.close()
            connection.close()

            return jsonify({'success': True, 'message': '注册成功'})
        else:
            return jsonify({'success': False, 'message': '数据库连接失败'})

    except Exception as e:
        return jsonify({'success': False, 'message': f'注册失败: {str(e)}'})


@app.route('/api/login', methods=['POST'])
def login():
    """用户登录API"""
    try:
        data = request.get_json()
        username = data.get('username')
        password = data.get('password')

        if not username or not password:
            return jsonify({'success': False, 'message': '请填写用户名和密码'})

        connection = get_db_connection()
        if connection:
            cursor = connection.cursor(dictionary=True)

            # 查询用户信息
            cursor.execute("""
                SELECT id, username, email, password_hash, full_name, role, team_name 
                FROM users WHERE username = %s AND is_active = TRUE
            """, (username,))

            user = cursor.fetchone()
            cursor.close()
            connection.close()

            if user and bcrypt.checkpw(password.encode('utf-8'), user['password_hash'].encode('utf-8')):
                # 生成JWT token
                token = jwt.encode({
                    'user': {
                        'id': user['id'],
                        'username': user['username'],
                        'role': user['role'],
                        'full_name': user['full_name']
                    },
                    'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=24)
                }, app.secret_key, algorithm='HS256')

                # 更新最后登录时间
                connection = get_db_connection()
                if connection:
                    cursor = connection.cursor()
                    cursor.execute("UPDATE users SET last_login = NOW() WHERE id = %s", (user['id'],))
                    connection.commit()
                    cursor.close()
                    connection.close()

                session['token'] = token
                session['user'] = user

                return jsonify({
                    'success': True,
                    'message': '登录成功',
                    'user': {
                        'id': user['id'],
                        'username': user['username'],
                        'full_name': user['full_name'],
                        'role': user['role'],
                        'team_name': user['team_name']
                    },
                    'redirect_url': '/main'  # 添加重定向URL
                })
            else:
                return jsonify({'success': False, 'message': '用户名或密码错误'})
        else:
            return jsonify({'success': False, 'message': '数据库连接失败'})

    except Exception as e:
        return jsonify({'success': False, 'message': f'登录失败: {str(e)}'})


@app.route('/api/logout', methods=['POST'])
def logout():
    """用户登出API"""
    session.clear()
    return jsonify({'success': True, 'message': '登出成功'})


@app.route('/api/user/profile')
@token_required
def get_user_profile(current_user):
    """获取用户个人信息"""
    return jsonify({'success': True, 'user': current_user})


@app.route('/api/users')
@token_required
def get_users(current_user):
    """获取用户列表（仅管理员可用）"""
    connection = get_db_connection()
    if connection:
        cursor = connection.cursor(dictionary=True)
        cursor.execute(
            "SELECT id, username, email, full_name, role, team_name, created_at, last_login FROM users WHERE is_active = TRUE")
        users = cursor.fetchall()
        cursor.close()
        connection.close()
        return jsonify({'success': True, 'users': users})
    else:
        return jsonify({'success': False, 'message': '数据库连接失败'})


if __name__ == '__main__':
    app.run(debug=True, port=5000)