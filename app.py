import os
import hashlib
import sqlite3
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for

app = Flask(__name__)

# Project folder ke andar hamesha sahi prooforigin.db use karne ke liye absolute path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_NAME = os.path.join(BASE_DIR, "prooforigin.db")

# Allowed file extensions as per document scope (PDF, DOCX, TXT, Images)
ALLOWED_EXTENSIONS = {'pdf', 'docx', 'txt', 'png', 'jpg', 'jpeg', 'gif'}


def init_db():
    """Initialize SQLite database with required schema."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS registered_files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_name TEXT NOT NULL,
            upload_date TEXT NOT NULL,
            file_hash TEXT NOT NULL
        )
    ''')
    conn.commit()
    conn.close()


def is_allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


def generate_sha256(file_stream):
    """Generate 64-character SHA-256 hash without saving the actual file."""
    sha256_hash = hashlib.sha256()
    for byte_block in iter(lambda: file_stream.read(4096), b""):
        sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()


def get_registered_files(limit=20):
    """Fetch registered file metadata and hashes from SQLite (zero file content)."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, file_name, upload_date, file_hash FROM registered_files ORDER BY id DESC LIMIT ?",
        (limit,)
    )
    rows = cursor.fetchall()
    conn.close()
    return [
        {
            "id": r[0],
            "file_name": r[1],
            "upload_date": r[2],
            "file_hash": r[3],
        }
        for r in rows
    ]


@app.route('/', methods=['GET'])
def index():
    return render_template('index.html', active_tab='register', registered_files=get_registered_files())


@app.route('/register', methods=['POST'])
def register_file():
    files_list = get_registered_files()

    if 'file' not in request.files or request.files['file'].filename == '':
        return render_template('index.html', active_tab='register',
                               reg_status='error', reg_msg='Please select a file to register.',
                               registered_files=files_list)

    file = request.files['file']
    if not is_allowed_file(file.filename):
        return render_template('index.html', active_tab='register',
                               reg_status='error', reg_msg='Unsupported file format. Allowed: PDF, DOCX, TXT, Images.',
                               registered_files=files_list)

    file_name = file.filename
    file_hash = generate_sha256(file.stream)
    upload_date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO registered_files (file_name, upload_date, file_hash) VALUES (?, ?, ?)",
        (file_name, upload_date, file_hash)
    )
    conn.commit()
    conn.close()

    return render_template(
        'index.html',
        active_tab='register',
        reg_status='success',
        reg_msg='File registered successfully!',
        file_name=file_name,
        upload_date=upload_date,
        file_hash=file_hash,
        registered_files=get_registered_files()
    )


@app.route('/verify', methods=['POST'])
def verify_file():
    files_list = get_registered_files()

    if 'file' not in request.files or request.files['file'].filename == '':
        return render_template('index.html', active_tab='verify',
                               ver_status='error', ver_msg='Please select a file to verify.',
                               registered_files=files_list)

    file = request.files['file']
    if not is_allowed_file(file.filename):
        return render_template('index.html', active_tab='verify',
                               ver_status='error', ver_msg='Unsupported file format. Allowed: PDF, DOCX, TXT, Images.',
                               registered_files=files_list)

    file_name = file.filename
    new_hash = generate_sha256(file.stream)

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    # 1. Exact SHA-256 hash se check karein ke yeh content pehle register hua hai ya nahi
    cursor.execute(
        "SELECT file_name, upload_date, file_hash FROM registered_files WHERE file_hash = ? ORDER BY id ASC LIMIT 1",
        (new_hash,)
    )
    hash_match = cursor.fetchone()

    if hash_match is not None:
        orig_name, upload_date, stored_hash = hash_match
        conn.close()
        return render_template(
            'index.html',
            active_tab='verify',
            ver_status='match',
            file_name=file_name,
            upload_date=f"{upload_date} (Original: {orig_name})",
            stored_hash=stored_hash,
            new_hash=new_hash,
            registered_files=files_list
        )

    # 2. Agar hash match nahi hua, to check karein ke kya is file_name ka koi purana record mojood hai (tampered/modified file)
    cursor.execute(
        "SELECT file_hash, upload_date FROM registered_files WHERE file_name = ? ORDER BY id DESC LIMIT 1",
        (file_name,)
    )
    name_record = cursor.fetchone()
    conn.close()

    if name_record is not None:
        stored_hash, upload_date = name_record
        return render_template(
            'index.html',
            active_tab='verify',
            ver_status='mismatch',
            file_name=file_name,
            upload_date=upload_date,
            stored_hash=stored_hash,
            new_hash=new_hash,
            registered_files=files_list
        )

    # 3. Agar na hash mila aur na hi file_name ka koi record mila
    return render_template(
        'index.html',
        active_tab='verify',
        ver_status='not_found',
        file_name=file_name,
        new_hash=new_hash,
        registered_files=files_list
    )


@app.route('/clear-history', methods=['POST'])
def clear_history():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM registered_files")
    conn.commit()
    conn.close()
    return redirect(url_for('index'))


if __name__ == '__main__':
    init_db()
    app.run(debug=True)