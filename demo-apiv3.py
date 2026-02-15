##
## =============================================
## ============== Bases de Dados ===============
## ============== LEI  2024/2025 ===============
## =============================================
## =================== Demo ====================
## =============================================
## =============================================
## === Department of Informatics Engineering ===
## =========== University of Coimbra ===========
## =============================================
##
## Authors:
##   João R. Campos <jrcampos@dei.uc.pt>
##   Nuno Antunes <nmsa@dei.uc.pt>
##   University of Coimbra
from collections import OrderedDict
import psycopg2
import flask
import logging
import psycopg
import time
import random
import datetime
import jwt
import bcrypt
from functools import wraps

app = flask.Flask(__name__)
app.config['JWT_SECRET_KEY'] = 'some_jwt_secret_key'

StatusCodes = {
    'success': 200,
    'api_error': 400,
    'internal_error': 500,
    'unauthorized': 401
}


##########################################################
## DEMO ENDPOINTS
## (the endpoints get_all_departments and add_departments serve only as examples!)
##########################################################

##
## Demo GET
##
## Obtain all departments in JSON format
##

@app.route('/departments/', methods=['GET'])
def get_all_departments():
    logger.info('GET /departments')

    conn = db_connection()
    cur = conn.cursor()

    try:
        cur.execute('SELECT ndep, nome, local FROM dep')
        rows = cur.fetchall()

        logger.debug('GET /departments - parse')
        Results = []
        for row in rows:
            logger.debug(row)
            content = {'ndep': int(row[0]), 'nome': row[1], 'localidade': row[2]}
            Results.append(content)  # appending to the payload to be returned

        response = {'status': StatusCodes['success'], 'results': Results}

    except (Exception, psycopg.DatabaseError) as error:
        logger.error(f'GET /departments - error: {error}')
        response = {'status': StatusCodes['internal_error'], 'errors': str(error)}

    finally:
        if conn is not None:
            conn.close()

    return flask.jsonify(response)


##
## Demo POST
##
## Add a new department in a JSON payload
##

@app.route('/departments/', methods=['POST'])
def add_departments():
    logger.info('POST /departments')
    payload = flask.request.get_json()

    conn = db_connection()
    cur = conn.cursor()

    logger.debug(f'POST /departments - payload: {payload}')

    # do not forget to validate every argument, e.g.,:
    if 'ndep' not in payload:
        response = {'status': StatusCodes['api_error'], 'results': 'ndep value not in payload'}
        return flask.jsonify(response)

    # parameterized queries, good for security and performance
    statement = 'INSERT INTO dep (ndep, nome, local) VALUES (%s, %s, %s)'
    values = (payload['ndep'], payload['nome'], payload['localidade'])

    try:
        cur.execute(statement, values)

        # commit the transaction
        conn.commit()
        response = {'status': StatusCodes['success'], 'results': f'Inserted dep {payload["ndep"]}'}

    except (Exception, psycopg.DatabaseError) as error:
        logger.error(f'POST /departments - error: {error}')
        response = {'status': StatusCodes['internal_error'], 'errors': str(error)}

        # an error occurred, rollback
        conn.rollback()

    finally:
        if conn is not None:
            conn.close()

    return flask.jsonify(response)


##########################################################
## DEMO ENDPOINTS END
##########################################################


##########################################################
## DATABASE ACCESS
##########################################################
def hashh(db):
    app.debug = True
    print("Hello")
    cur = db.cursor()

    # 1. Buscar todos os usuários
    cur.execute("SELECT email, senha FROM users")
    users = cur.fetchall()

    for username, plain_password in users:
        if not plain_password.startswith('$2b$'):  # só atualiza se ainda não está hasheada
            hashed = bcrypt.hashpw(plain_password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
            cur.execute("UPDATE users SET senha = %s WHERE email = %s", (hashed, username))

    db.commit()
    print("Senhas atualizadas com sucesso.")


def db_connection():
    db = psycopg.connect(
        user='postgres',
        password='Universidade2022',
        host='127.0.0.1',
        port='5432',
        dbname='bdProjeto'
    )
    return db


##########################################################
## AUTHENTICATION HELPERS
##########################################################

def token_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        token = flask.request.headers.get('Authorization')
        if not token:
            return flask.jsonify({'status': 'unauthorized', 'errors': 'Token is missing!', 'results': None}), 401
        try:
            token = token.split(" ")[1]  # Caso o token seja passado como "Bearer <token>"
            decoded_token = jwt.decode(token, app.config['JWT_SECRET_KEY'], algorithms=["HS256"])
        except jwt.ExpiredSignatureError:
            return flask.jsonify({'status': 'unauthorized', 'errors': 'Token has expired', 'results': None}), 401
        except jwt.InvalidTokenError:
            return flask.jsonify({'status': 'unauthorized', 'errors': 'Invalid token', 'results': None}), 401
        return f(*args, **kwargs)

    return decorated_function


##########################################################
## ENDPOINTS
##########################################################

def authorize_staff_only():
    token = flask.request.headers.get('Authorization')
    if not token:
        return {'error': 'Token is missing!'}

    try:
        token = token.split(" ")[1] if " " in token else token  # Caso o token seja passado como "Bearer <token>"
        decoded_token = jwt.decode(token, app.config['JWT_SECRET_KEY'], algorithms=["HS256"])
        role = decoded_token.get('role')  # Obtendo o papel (role) do token

        if role != 'staff':
            return {'error': 'Unauthorized access, only staff can perform this action'}

        return {'ok': True}

    except jwt.ExpiredSignatureError:
        return {'error': 'Token has expired'}
    except jwt.InvalidTokenError:
        return {'error': 'Invalid token'}


@app.route('/bdProjeto/user', methods=['PUT'])
def login_user():
    data = flask.request.get_json()
    username = data.get('email')
    password = data.get('senha')

    if not username or not password:
        return flask.jsonify(
            {'status': StatusCodes['api_error'], 'errors': 'Username and password are required', 'results': None})

    try:
        conn = db_connection()
        cur = conn.cursor()

        # Buscar o hash da senha do usuário
        query = "SELECT email, senha, funcao FROM users WHERE email = %s"
        cur.execute(query, (username,))
        user = cur.fetchone()

        if not user:
            return flask.jsonify(
                {'status': StatusCodes['unauthorized'], 'errors': 'Invalid credentials', 'results': None})

        stored_username, stored_password_hash, role = user

        # Verificar a senha com bcrypt
        if not bcrypt.checkpw(password.encode('utf-8'), stored_password_hash.encode('utf-8')):
            return flask.jsonify(
                {'status': StatusCodes['unauthorized'], 'errors': 'Invalid credentials', 'results': None})

        # Gerar o token JWT incluindo o role
        token = jwt.encode(
            {'username': stored_username, 'role': role,
             'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=1)},
            app.config['JWT_SECRET_KEY'], algorithm="HS256"
        )

        response = {'status': StatusCodes['success'], 'errors': None, 'results': token}
        return flask.jsonify(response)

    except Exception as error:
        logger.error(f'Error: {error}')
        return flask.jsonify({'status': StatusCodes['internal_error'], 'errors': str(error), 'results': None})

    finally:
        if conn:
            conn.close()



@app.route('/bdProjeto/register/student', methods=['POST'])
@token_required
def register_student():
    check = authorize_staff_only()
    if 'error' in check:
        return flask.jsonify({'status': StatusCodes['unauthorized'], 'errors': check['error'], 'results': None})
    logger.info('POST /dbproj/register/student')
    payload = flask.request.get_json()

    conn = db_connection()
    cur = conn.cursor()

    logger.debug(f'POST /dbproj/register/student - payload: {payload}')

    # do not forget to validate every argument, e.g.,:
    # if 'student_id' not in payload:
    #    response = {'status': StatusCodes['api_error'], 'results': 'student_id value not in payload'}
    #    return flask.jsonify(response)
    atributos = ['student_id', 'name', 'email', 'address', 'phone_number', 'password']
    for atributo in atributos:
        if atributo not in payload:
            response = {'status': StatusCodes['api_error'], 'results': f'{atributo} value not in payload'}
            return flask.jsonify(response), 400

    # hash da senha
    hashed_password = bcrypt.hashpw(payload['password'].encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    # parameterized queries, good for security and performance
    statement = 'INSERT INTO student (student_id, name, email,address,phone_number) VALUES (%s, %s, %s,%s,%s)'
    values = (payload['student_id'], payload['name'], payload['email'], payload['address'], payload['phone_number'])

    # criar login
    insert_users = 'INSERT INTO users (email, senha, funcao) VALUES (%s, %s, %s)'
    values_users = (payload['email'], hashed_password, 'student')
    try:
        cur.execute(statement, values)
        cur.execute(insert_users, values_users)

        # commit the transaction
        conn.commit()
        response = {'status': StatusCodes['success'],
                    'results': f'Inserted student with id: {payload["student_id"]}'}

    except (Exception, psycopg2.DatabaseError) as error:
        logger.error(f'POST /dbproj/register/student - error: {error}')
        response = {'status': StatusCodes['internal_error'], 'errors': str(error)}

        # an error occurred, rollback
        conn.rollback()

    finally:
        if conn is not None:
            conn.close()

    return flask.jsonify(response)


@app.route('/bdProjeto/register/staff', methods=['POST'])
@token_required
def register_staff():
    check = authorize_staff_only()
    if 'error' in check:
        return flask.jsonify({'status': StatusCodes['unauthorized'], 'errors': check['error'], 'results': None})
    logger.info('POST /dbproj/register/staff')
    payload = flask.request.get_json()

    conn = db_connection()
    cur = conn.cursor()

    logger.debug(f'POST /dbproj/register/staff - payload: {payload}')

    # Validar os atributos necessários para instructor
    atributos = ['staff_id', 'name', 'email', 'password']
    for atributo in atributos:
        if atributo not in payload:
            response = {'status': StatusCodes['api_error'], 'results': f'{atributo} value not in payload'}
            return flask.jsonify(response), 400

    hashed_password = bcrypt.hashpw(payload['password'].encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

    # Query parametrizada para instructor
    statement = 'INSERT INTO instructor (instructor_id, name, email) VALUES (%s, %s, %s)'
    values = (payload['instructor_id'], payload['name'], payload['email'])

    insert_users = 'INSERT INTO users (email, senha, funcao) VALUES (%s, %s, %s)'
    values_users = (payload['email'], hashed_password, 'staff')

    try:
        cur.execute(statement, values)
        cur.execute(insert_users, values_users)

        # commit the transaction
        conn.commit()
        response = {'status': StatusCodes['success'],
                    'results': f'Inserted instructor with id: {payload["instructor_id"]}'}

    except (Exception, psycopg2.DatabaseError) as error:
        logger.error(f'POST /dbproj/register/instructor - error: {error}')
        response = {'status': StatusCodes['internal_error'], 'errors': str(error)}

        # an error occurred, rollback
        conn.rollback()

    finally:
        if conn is not None:
            conn.close()

    return flask.jsonify(response)


@app.route('/bdProjeto/register/instructor', methods=['POST'])
@token_required
def register_instructor():
    check = authorize_staff_only()
    if 'error' in check:
        return flask.jsonify({'status': StatusCodes['unauthorized'], 'errors': check['error'], 'results': None})
    logger.info('POST /dbproj/register/instructor')
    payload = flask.request.get_json()

    conn = db_connection()
    cur = conn.cursor()

    logger.debug(f'POST /dbproj/register/instructor - payload: {payload}')

    # Validar os atributos necessários para instructor
    atributos = ['instructor_id', 'name', 'email', 'password']
    for atributo in atributos:
        if atributo not in payload:
            response = {'status': StatusCodes['api_error'], 'results': f'{atributo} value not in payload'}
            return flask.jsonify(response), 400

    hashed_password = bcrypt.hashpw(payload['password'].encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

    # Query parametrizada para instructor
    statement = 'INSERT INTO instructor (instructor_id, name, email) VALUES (%s, %s, %s)'
    values = (payload['instructor_id'], payload['name'], payload['email'])

    insert_users = 'INSERT INTO users (email, senha, funcao) VALUES (%s, %s, %s)'
    values_users = (payload['email'], hashed_password, 'instructor')

    try:
        cur.execute(statement, values)
        cur.execute(insert_users, values_users)

        # commit the transaction
        conn.commit()
        response = {'status': StatusCodes['success'],
                    'results': f'Inserted instructor with id: {payload["instructor_id"]}'}

    except (Exception, psycopg2.DatabaseError) as error:
        logger.error(f'POST /dbproj/register/instructor - error: {error}')
        response = {'status': StatusCodes['internal_error'], 'errors': str(error)}

        # an error occurred, rollback
        conn.rollback()

    finally:
        if conn is not None:
            conn.close()

    return flask.jsonify(response)


@app.route('/bdProjeto/enroll_degree/<degree_id>', methods=['POST'])
@token_required
def enroll_degree(degree_id):
    logger.info(f'GET /bdProjeto/enroll_degree/{degree_id}')
    payload = flask.request.get_json()

    conn = db_connection()
    cur = conn.cursor()

    logger.debug(f'POST /bdProjeto/enroll_degree/{degree_id} - payload: {payload}')

    # Validar os atributos necessários para instructor
    atributos = ['student_id', 'date']
    for atributo in atributos:
        if atributo not in payload:
            response = {'status': StatusCodes['api_error'], 'results': f'{atributo} value not in payload'}
            return flask.jsonify(response), 400

    # Query parametrizada para instructor
    statement = 'INSERT INTO academic_record (student_id, degree_id, academic_avg,approved_courses) VALUES (%s,%s, 0,0)'
    values = (payload['student_id'],degree_id);#payload['date']

    try:
        cur.execute(statement, values)
        # commit the transaction
        conn.commit()
        response = {'status': StatusCodes['success'],
                    'results': f'Student com id: {payload["student_id"]} enrolled no degree com id: {degree_id} no dia: {payload["date"]}.'}

    except (Exception, psycopg2.DatabaseError) as error:
        logger.error(f'POST /bdProjeto/enroll_degree/{degree_id} - error: {error}')
        response = {'status': StatusCodes['internal_error'], 'errors': str(error)}

        # an error occurred, rollback
        conn.rollback()

    finally:
        if conn is not None:
            conn.close()

    return flask.jsonify(response)


@app.route('/bdProjeto/enroll_activity/<activity_id>', methods=['POST'])
@token_required
def enroll_activity(activity_id):
    logger.info(f'GET /bdProjeto/enroll_degree/{activity_id}')
    payload = flask.request.get_json()

    conn = db_connection()
    cur = conn.cursor()

    logger.debug(f'POST /bdProjeto/enroll_activity/{activity_id} - payload: {payload}')

    # Validar os atributos necessários para instructor
    atributos = ['student_id', 'activity_id']
    for atributo in atributos:
        if atributo not in payload:
            response = {'status': StatusCodes['api_error'], 'results': f'{atributo} value not in payload'}
            return flask.jsonify(response), 400

    # Query parametrizada para instructor
    statement = 'INSERT INTO student_activity (student_id, activity_id) VALUES (%s,%s)'
    values = (payload['student_id'],activity_id);

    try:
        cur.execute(statement, values)
        # commit the transaction
        conn.commit()
        response = {'status': StatusCodes['success'],
                    'results': f'Student com id: {payload["student_id"]} enrolled na activity com id: {activity_id} '}

    except (Exception, psycopg2.DatabaseError) as error:
        logger.error(f'POST /bdProjeto/enroll_activity/{activity_id} - error: {error}')
        response = {'status': StatusCodes['internal_error'], 'errors': str(error)}

        # an error occurred, rollback
        conn.rollback()

    finally:
        if conn is not None:
            conn.close()

    return flask.jsonify(response)


@app.route('/bdProjeto/enroll_course_edition/<course_edition_id>', methods=['POST'])
#@token_required
def enroll_course_edition(course_edition_id):
    data = flask.request.get_json()
    classes = data.get('classes', [])

    if not classes:
        return flask.jsonify({
            'status': StatusCodes['api_error'],
            'errors': 'Classes are required',
            'results': None
        }), 400

    conn = db_connection()
    cur = conn.cursor()
    try:
        for class1 in classes:
            student_id=class1[0]
            course_id=class1[1]
            class_id=class1[2]
            cur.execute("""
                        INSERT INTO student_class (student_id,  class_id,course_id, edition_id)
                        VALUES (%s, %s, %s, %s)
                    """, (student_id,  class_id,course_id, course_edition_id))

        conn.commit()

        response = {
            'status': StatusCodes['success'],
            'errors': None,
            'message': 'Inscrição feita com sucesso'
        }

    except (Exception, psycopg2.DatabaseError) as error:
        conn.rollback()
        logger.error(f'POST /bdProjeto/enroll_course_edition/{course_edition_id} - error: {error}')
        response = {
            'status': StatusCodes['internal_error'],
            'errors': getattr(error, 'pgerror', str(error))
        }

    finally:
        if conn is not None:
            conn.close()

    return flask.jsonify(response)


@app.route('/bdProjeto/submit_grades/<course_edition_id>', methods=['POST'])
#@token_required

def submit_grades(course_edition_id):
    data = flask.request.get_json()
    period = data.get('period')
    grades = data.get('grades', [])

    if not period or not grades:
        return flask.jsonify({
            'status': StatusCodes['api_error'],
            'errors': 'Evaluation period and grades are required',
            'results': None
        }), 400

    conn = db_connection()
    cur = conn.cursor()

    try:
        for grade in grades:
            student_id = grade[0]#grade['student_id']
            course_id = grade[1]#grade['course_id']
            score = grade[2]#grade['score']

            cur.execute("""
                INSERT INTO evaluation (student_id, course_id, edition_id, period_number, score)
                VALUES (%s, %s, %s, %s, %s)
            """, (student_id, course_id, course_edition_id, period, score))

        conn.commit()

        response = {
            'status': StatusCodes['success'],
            'errors': None,
            'message': 'Notas inseridas com sucesso.'
        }

    except (Exception, psycopg2.DatabaseError) as error:
        conn.rollback()
        logger.error(f'POST /submit_grades/{course_edition_id} - error: {error}')
        response = {
            'status': StatusCodes['internal_error'],
            'errors': str(error)
        }

    finally:
        if conn is not None:
            conn.close()

    return flask.jsonify(response)


@app.route('/bdProjeto/student_details/<student_id>', methods=['GET'])
@token_required
def student_details(student_id):
    def student_details(student_id):
        logger.info(f'GET /bdProjeto/student_details/{student_id}')

        conn = db_connection()
        cur = conn.cursor()

        try:
            cur.execute("""
                SELECT student_id, name, email, address, phone_number
                FROM student
                WHERE student_id = %s
            """, (student_id,))

            row = cur.fetchone()

            if row is None:
                response = {'status': StatusCodes['api_error'],
                            'errors': f'Estudante com ID {student_id} não encontrado.'}
                return flask.jsonify(response), 404

            logger.debug(f'GET /bdProjeto/student_details/{student_id} - parse')
            content = OrderedDict([
                ('student_id', int(row[0])),
                ('name', row[1]),
                ('email', row[2]),
                ('address', row[3]),
                ('phone_number', row[4])
            ])

            response = {'status': StatusCodes['success'], 'results': content}

        except (Exception, psycopg2.DatabaseError) as error:
            logger.error(f'GET /bdProjeto/student_details/{student_id} - error: {error}')
            response = {'status': StatusCodes['internal_error'], 'errors': str(error)}

        finally:
            if conn is not None:
                conn.close()

        return flask.jsonify(response)


@app.route('/bdProjeto/degree_details/<degree_id>', methods=['GET'])
@token_required
def degree_details(degree_id):
    logger.info(f'GET /bdProjeto/student_details/{degree_id}')

    conn = db_connection()
    cur = conn.cursor()

    try:
        cur.execute("""SELECT d.name AS degree_name,
       d.active,
       c.name AS course_name,
       c.description,
       c.ects,
       ce.edition_id,
       ce.start_time,
       ce.end_time,
       ce.capacity,
       i.name AS coordinator_name,
       i.email AS coordinator_email
FROM degree d
JOIN degree_course dc ON d.degree_id = dc.degree_id
JOIN course c ON dc.course_id = c.course_id
JOIN course_edition ce ON c.course_id = ce.course_id
JOIN instructor i ON ce.coordinator_id = i.instructor_id
where d.degree_id =%s""", (degree_id,))

        rows = cur.fetchall()
        if rows is None:
            response = {'status': StatusCodes['api_error'],
                        'errors': f'Degree com ID {degree_id} nÃ£o encontrado na base de dados.'}
            return flask.jsonify(response), 404

        logger.debug(f'GET /bdProjeto/student_details/{degree_id} - parse')
        Results = []

        for row in rows:
            logger.debug(row)
            content = {
                'degree_name': row[0],
                'active': row[1],
                'course_name': row[2],
                'description': row[3],
                'ects': row[4],
                'edition_id': row[5],
                'start_time': row[6],
                'end_time': row[7],
                'capacity': row[8],
                'coordinator_name': row[9],
                'coordinator_email': row[10]
            }
            Results.append(content)

        response = {
            'status': StatusCodes['success'],
            'results': Results
        }

    except (Exception, psycopg.DatabaseError) as error:
        logger.error(f'GET /bdProjeto/student_details/{degree_id} - error: {error}')
        response = {'status': StatusCodes['internal_error'], 'errors': str(error)}

    finally:
        if conn is not None:
            conn.close()

    return flask.jsonify(response)

@app.route('/bdProjeto/top3', methods=['GET'])
@token_required
def top3_students():
    check = authorize_staff_only()
    if 'error' in check:
        return flask.jsonify({
            'status': StatusCodes['unauthorized'],
            'errors': check['error'],
            'results': None
        }), 401

    conn = db_connection()
    cur = conn.cursor()

    try:
        query = """
            SELECT 
                s.name AS student_name,
                ar.academic_avg AS average_grade,
                json_agg(DISTINCT jsonb_build_object(
                    'course_edition_id', ce.edition_id,
                    'course_edition_name', c.name,
                    'grade', e.grade
                )) AS grades,
                json_agg(DISTINCT ea.description) FILTER (WHERE ea.description IS NOT NULL) AS activities
            FROM student s
            JOIN academic_record ar ON s.student_id = ar.student_id
            JOIN enrollment e ON s.student_id = e.student_id
            JOIN course_edition ce ON e.edition_id = ce.edition_id
            JOIN course c ON ce.course_id = c.course_id
            LEFT JOIN student_activity sa ON s.student_id = sa.student_id
            LEFT JOIN extracurricular_activity ea ON sa.activity_id = ea.activity_id
            JOIN degree d ON ar.degree_id = d.degree_id
            WHERE d.active = TRUE
            GROUP BY s.name, ar.academic_avg
            ORDER BY ar.academic_avg DESC
            LIMIT 3;
        """
        cur.execute(query)
        rows = cur.fetchall()

        results = []
        for row in rows:
            student_name, avg_grade, grades_json, activities = row
            results.append({
                'student_name': student_name,
                'average_grade': float(avg_grade),
                'grades': grades_json,
                'activities': activities or []
            })

        response = {
            'status': StatusCodes['success'],
            'errors': None,
            'results': results
        }

    except Exception as e:
        logger.error(f'GET /dbproj/top3 - error: {e}')
        response = {
            'status': StatusCodes['internal_error'],
            'errors': str(e),
            'results': None
        }

    finally:
        if conn:
            conn.close()

    return flask.jsonify(response)



@app.route('/bdProjeto/top_by_district', methods=['GET'])
@token_required
def top_by_district():
    logger.info(f'GET /bdProjeto/top_by_district')
    conn = db_connection()
    cur = conn.cursor()

    try:
        cur.execute("""SELECT
        district_max_grade.district,
        district_max_grade.max_grade,
    	s.student_id,
        s.name,
    	s.email
    FROM
        (
            SELECT 
                TRIM(SPLIT_PART(s.address, ',', 2)) AS district,
                MAX(ar.academic_avg) AS max_grade
            FROM 
                student s
            JOIN 
                academic_record ar ON s.student_id = ar.student_id
            GROUP BY 
                district
        ) AS district_max_grade
    	--faz uma tabela com os destritos e a média mais alta em cada um deles
    JOIN academic_record ar ON ar.academic_avg = district_max_grade.max_grade
    	--depois vamos encontrar o id do student/s com essa nota E destrito no academic_record
    JOIN student s ON s.student_id = ar.student_id
    AND TRIM(SPLIT_PART(s.address, ',', 2)) = district_max_grade.district;
    	--vamos buscar as informações do aluno com esse id""")

        rows = cur.fetchall()
        if rows is None:
            response = {'status': StatusCodes['api_error'],
                        'errors': f'Erro na procura dos dados na base de dados.'}
            return flask.jsonify(response), 404

        logger.debug(f'GET /bdProjeto/top_by_district - parse')
        Results = []

        for row in rows:
            logger.debug(row)
            content = {
                'district': row[0],
                'best grade': row[1],
                'best student id': row[2],
                'best student name': row[3],
                'best student email': row[4],
            }
            Results.append(content)

        response = {
            'status': StatusCodes['success'],
            'results': Results
        }

    except (Exception, psycopg2.DatabaseError) as error:
        logger.error(f'GET /bdProjeto/top_by_district - error: {error}')
        response = {'status': StatusCodes['internal_error'], 'errors': str(error)}

    finally:
        if conn is not None:
            conn.close()

    return flask.jsonify(response)


@app.route('/bdProjeto/report', methods=['GET'])
@token_required
def monthly_report():
    logger.info(f'GET /bdProjeto/report')
    conn = db_connection()
    cur = conn.cursor()

    try:
        cur.execute("""
               SELECT 
                   EXTRACT(MONTH FROM e.start_time) AS month,
                   e.approved AS max_approved,
                   e.edition_id,
                   c.name
               FROM
                   (
                       SELECT 
                           EXTRACT(MONTH FROM start_time) AS month,
                           MAX(approved) AS max_approved
                       FROM 
                           course_edition
                       GROUP BY 
                           EXTRACT(MONTH FROM start_time)
                   ) AS month_maxapproved
               JOIN course_edition e 
                   ON month_maxapproved.max_approved = e.approved
                   AND month_maxapproved.month = EXTRACT(MONTH FROM e.start_time)
               JOIN course c ON c.course_id = e.course_id
               ORDER BY month;
           """)

        rows = cur.fetchall()
        if not rows:
            response = {
                'status': StatusCodes['api_error'],
                'errors': 'Nenhum dado encontrado na base de dados.'
            }
            return flask.jsonify(response), 404

        logger.debug(f'GET /bdProjeto/report - parse')
        resultReport = []

        for row in rows:
            logger.debug(row)
            report = {
                'month': int(row[0]),
                'approved': row[1],
                'course_edition_id': row[2],
                'course_edition_name': row[3]
            }
            resultReport.append(report)

        response = {
            'status': StatusCodes['success'],
            'errors': None,
            'results': resultReport
        }

    except (Exception, psycopg2.DatabaseError) as error:
        logger.error(f'GET /bdProjeto/report - error: {error}')
        response = {
            'status': StatusCodes['internal_error'],
            'errors': str(error)
        }

    finally:
        if conn is not None:
            conn.close()

    return flask.jsonify(response)


@app.route('/bdProjeto/delete_details/<student_id>', methods=['DELETE'])
@token_required
def delete_student(student_id):
    check = authorize_staff_only()
    if 'error' in check:
        return flask.jsonify({'status': StatusCodes['unauthorized'], 'errors': check['error'], 'results': None})

    conn = db_connection()
    cur = conn.cursor()

    try:

        cur.execute("SELECT email FROM student WHERE student_id = %s", (student_id,))
        student = cur.fetchone()
        email = student[0]

        cur.execute("DELETE FROM student WHERE student_id = %s", (student_id,))

        # Deletar o usuário correspondente pelo email
        cur.execute("DELETE FROM users WHERE email = %s", (email,))

        # Verifica se algum registro foi deletado
        if cur.rowcount == 0:
            response = {'status': StatusCodes['not_found'], 'results': f'Student id {student_id} not found'}
            status_code = 404
        else:
            conn.commit()
            response = {'status': StatusCodes['success'], 'results': f'Student id {student_id} deleted'}
            status_code = 200


    except (Exception, psycopg2.DatabaseError) as error:
        response = {'status': StatusCodes['internal_error'], 'errors': str(error), 'results': None}
        status_code = 500

    finally:
        if conn is not None:
            conn.close()

    return flask.jsonify(response), status_code


if __name__ == '__main__':
    conn = db_connection()
    #hashh(conn)  # y
    conn.close()
    # set up logging
    logging.basicConfig(filename='log_file.log')
    logger = logging.getLogger('logger')
    logger.setLevel(logging.DEBUG)
    ch = logging.StreamHandler()
    ch.setLevel(logging.DEBUG)

    # create formatter
    formatter = logging.Formatter('%(asctime)s [%(levelname)s]:  %(message)s', '%H:%M:%S')
    ch.setFormatter(formatter)
    logger.addHandler(ch)

    host = '127.0.0.1'
    port = 8080
    app.run(host=host, debug=True, threaded=True, port=port)
    logger.info(f'API stubs online: http://{host}:{port}')
