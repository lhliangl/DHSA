"""Idempotent seed data for the Dataset A live smoke targets.

Only inserts test-only accounts/rows used by the live DHSA configs:
WackoPicko, Events_Lister, Scarf and JspBlog.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pymysql

SOCKET = "/home/lhl/dhsa/env/mysql_run/mysqld.sock"


def conn(db=None):
    return pymysql.connect(
        unix_socket=SOCKET,
        user="root",
        password="root",
        database=db,
        autocommit=True,
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
    )


def exec_sql(db, sql, args=None):
    c = conn(db)
    try:
        with c.cursor() as cur:
            cur.execute(sql, args or ())
            return cur.lastrowid
    finally:
        c.close()


def fetchone(db, sql, args=None):
    c = conn(db)
    try:
        with c.cursor() as cur:
            cur.execute(sql, args or ())
            return cur.fetchone()
    finally:
        c.close()


def seed_wackopicko():
    db = "wackopicko"
    exec_sql(db, """INSERT INTO users
        (id, login, firstname, lastname, password, salt, tradebux, created_on, last_login_on)
        VALUES (101, 'dsha_alice', 'Alice', 'Dsha', SHA1(CONCAT('AlicePass123!', 'MTIz')), 'MTIz', 100, NOW(), NOW())
        ON DUPLICATE KEY UPDATE firstname=VALUES(firstname), lastname=VALUES(lastname),
          password=VALUES(password), salt=VALUES(salt)""")
    exec_sql(db, """INSERT INTO users
        (id, login, firstname, lastname, password, salt, tradebux, created_on, last_login_on)
        VALUES (102, 'dsha_bob', 'Bob', 'Dsha', SHA1(CONCAT('BobPass123!', 'NDU2')), 'NDU2', 100, NOW(), NOW())
        ON DUPLICATE KEY UPDATE firstname=VALUES(firstname), lastname=VALUES(lastname),
          password=VALUES(password), salt=VALUES(salt)""")
    exec_sql(db, """INSERT INTO pictures
        (id, title, width, height, tag, filename, price, high_quality, created_on, user_id)
        VALUES (101, 'DshaAlicePictureAlpha', 128, 128, 'flowers', 'flowers/flowers.jpg', 20,
                'dsha_alice_hq_key_101', NOW(), 101)
        ON DUPLICATE KEY UPDATE title=VALUES(title), filename=VALUES(filename),
          high_quality=VALUES(high_quality), user_id=VALUES(user_id)""")
    exec_sql(db, """INSERT INTO pictures
        (id, title, width, height, tag, filename, price, high_quality, created_on, user_id)
        VALUES (102, 'DshaBobPictureAlpha', 128, 128, 'house', 'house/My_House.jpg', 20,
                'dsha_bob_hq_key_102', NOW(), 102)
        ON DUPLICATE KEY UPDATE title=VALUES(title), filename=VALUES(filename),
          high_quality=VALUES(high_quality), user_id=VALUES(user_id)""")
    return {"users": [101, 102], "pictures": [101, 102]}


def seed_events_lister():
    db = "events_lister"
    exec_sql(db, """CREATE TABLE IF NOT EXISTS events (
        id int(6) NOT NULL auto_increment,
        event text NOT NULL,
        hour varchar(2) NOT NULL, minute varchar(2) NOT NULL, ampm varchar(2) NOT NULL,
        hour_end varchar(2) NOT NULL, minute_end varchar(2) NOT NULL, ampm_end varchar(2) NOT NULL,
        month varchar(2) NOT NULL, day varchar(2) NOT NULL, year varchar(4) NOT NULL,
        month_end varchar(2) NOT NULL, day_end varchar(2) NOT NULL, year_end varchar(4) NOT NULL,
        month_show varchar(2) NOT NULL, day_show varchar(2) NOT NULL, year_show varchar(4) NOT NULL,
        location varchar(255) NOT NULL, email varchar(100) NOT NULL, phone varchar(20) NOT NULL,
        link varchar(255) NOT NULL, link_name varchar(255) NOT NULL,
        description text NOT NULL, html int(1) NOT NULL,
        PRIMARY KEY (id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""")
    exec_sql(db, """CREATE TABLE IF NOT EXISTS no_events (
        id int(1) NOT NULL, description text NOT NULL, PRIMARY KEY (id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""")
    exec_sql(db, """CREATE TABLE IF NOT EXISTS admin (
        id int(1) NOT NULL auto_increment, uname varchar(255) NOT NULL,
        pword varchar(255) NOT NULL, PRIMARY KEY (id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""")
    # Remove rows left by previous automated write probes so the baseline is stable.
    exec_sql(db, "DELETE FROM events WHERE id > 1")
    exec_sql(db, "DELETE FROM admin WHERE id > 2")
    pword = hashlib.md5(b"AdminPass123!bla947").hexdigest()
    exec_sql(db, """INSERT INTO admin (id, uname, pword) VALUES (1, 'admin@example.local', %s)
        ON DUPLICATE KEY UPDATE uname=VALUES(uname), pword=VALUES(pword)""", (pword,))
    exec_sql(db, """INSERT INTO no_events (id, description)
        VALUES (1, 'DshaNoEventsMessageAlpha') ON DUPLICATE KEY UPDATE description=VALUES(description)""")
    exec_sql(db, """INSERT INTO events (id, event, hour, minute, ampm, hour_end, minute_end, ampm_end,
        month, day, year, month_end, day_end, year_end, month_show, day_show, year_show,
        location, email, phone, link, link_name, description, html)
        VALUES (1, 'DshaEventAlpha', '10', '00', 'AM', '11', '00', 'AM',
        '12', '31', '2026', '12', '31', '2026', '12', '31', '2026',
        'DshaTestLocation', 'dsha@example.local', '415-555-0100', 'http://example.local/event',
        'DshaEventLink', 'DshaEventDescriptionAlpha', 0)
        ON DUPLICATE KEY UPDATE event=VALUES(event), description=VALUES(description)""")
    return {"admin": "admin@example.local"}


def seed_scarf():
    db = "scarf"
    exec_sql(db, """CREATE TABLE IF NOT EXISTS users (
        user_id INT NOT NULL auto_increment, email VARCHAR(200) NOT NULL,
        password VARCHAR(50) NOT NULL, firstname VARCHAR(200) NOT NULL,
        lastname VARCHAR(200) NOT NULL, affiliation VARCHAR(200) NOT NULL,
        showemail tinyint(1) DEFAULT 0 NOT NULL,
        privilege ENUM('admin','user') NOT NULL DEFAULT 'user',
        PRIMARY KEY (user_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""")
    exec_sql(db, """CREATE TABLE IF NOT EXISTS papers (
        paper_id INT NOT NULL AUTO_INCREMENT, title VARCHAR(200) NOT NULL,
        abstract TEXT NOT NULL, pdf LONGBLOB NOT NULL, pdfname VARCHAR(200) NOT NULL,
        session_id INT NOT NULL, `order` INT NOT NULL,
        PRIMARY KEY (paper_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""")
    exec_sql(db, """CREATE TABLE IF NOT EXISTS sessions (
        session_id INT NOT NULL AUTO_INCREMENT, name VARCHAR(200) NOT NULL,
        user_id INT NOT NULL, starttime DATETIME NOT NULL, duration INT NOT NULL,
        PRIMARY KEY (session_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""")
    exec_sql(db, """CREATE TABLE IF NOT EXISTS authors (
        paper_id INT NOT NULL, user_id INT NOT NULL, `order` INT NOT NULL,
        PRIMARY KEY (paper_id, `order`)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""")
    exec_sql(db, """CREATE TABLE IF NOT EXISTS comments (
        comment_id INT NOT NULL AUTO_INCREMENT, user_id INT NOT NULL,
        paper_id INT NOT NULL, comment TEXT NOT NULL, date DATETIME NOT NULL,
        approved tinyint(1) DEFAULT 0 NOT NULL,
        PRIMARY KEY (comment_id)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""")
    exec_sql(db, """CREATE TABLE IF NOT EXISTS options (
        name VARCHAR(200) NOT NULL, type ENUM('text','file','boolean') NOT NULL,
        value TEXT NOT NULL, PRIMARY KEY (name)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""")
    exec_sql(db, """CREATE TABLE IF NOT EXISTS files (
        paper_id INT NOT NULL, name VARCHAR(200) NOT NULL, ext VARCHAR(200) NOT NULL,
        type VARCHAR(200) NOT NULL, data LONGBLOB NOT NULL,
        PRIMARY KEY (paper_id, name)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""")
    options = [
        ("Conference Name", "text", "SCARF - Stanford Conference And Research Forum"),
        ("Banner Image", "file", "images/logo.jpg"),
        ("Background Image", "file", "images/container.jpg"),
        ("Style File (CSS)", "file", "style.css"),
        ("Is Forum Moderated (emails the admins on every post)", "boolean", "0"),
    ]
    for name, typ, value in options:
        exec_sql(db, "INSERT INTO options (name, type, value) VALUES (%s,%s,%s) "
                     "ON DUPLICATE KEY UPDATE type=VALUES(type), value=VALUES(value)",
                 (name, typ, value))
    users = [
        (1, "admin@scarf.local", hashlib.md5(b"AdminPass123!").hexdigest(), "Admin", "Dsha", "Dsha Lab", 0, "admin"),
        (2, "alice@scarf.local", hashlib.md5(b"AlicePass123!").hexdigest(), "Alice", "Dsha", "Dsha Lab", 0, "user"),
    ]
    for uid, email, pwd, fn, ln, aff, show, priv in users:
        exec_sql(db, """INSERT INTO users (user_id, email, password, firstname, lastname, affiliation, showemail, privilege)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
            ON DUPLICATE KEY UPDATE email=VALUES(email), password=VALUES(password),
              firstname=VALUES(firstname), lastname=VALUES(lastname),
              affiliation=VALUES(affiliation), privilege=VALUES(privilege)""",
                 (uid, email, pwd, fn, ln, aff, show, priv))
    exec_sql(db, """INSERT INTO sessions (session_id, name, user_id, starttime, duration)
        VALUES (1, 'DshaSessionAlpha', 1, '2026-12-17 10:00:00', 60)
        ON DUPLICATE KEY UPDATE name=VALUES(name), user_id=VALUES(user_id),
          starttime=VALUES(starttime), duration=VALUES(duration)""")
    exec_sql(db, """INSERT INTO papers (paper_id, title, abstract, pdf, pdfname, session_id, `order`)
        VALUES (1, 'DshaPaperAlpha', 'Dsha paper abstract alpha', '', 'dsha.pdf', 1, 1)
        ON DUPLICATE KEY UPDATE title=VALUES(title), abstract=VALUES(abstract),
          session_id=VALUES(session_id), `order`=VALUES(`order`)""")
    exec_sql(db, """INSERT INTO authors (paper_id, user_id, `order`) VALUES (1, 1, 1)
        ON DUPLICATE KEY UPDATE user_id=VALUES(user_id)""")
    exec_sql(db, """INSERT INTO comments (comment_id, user_id, paper_id, comment, date, approved)
        VALUES (1, 2, 1, 'Dsha pending comment secret 8842', NOW(), 0)
        ON DUPLICATE KEY UPDATE user_id=VALUES(user_id), paper_id=VALUES(paper_id),
          comment=VALUES(comment), approved=VALUES(approved)""")
    return {"users": [1, 2], "session": 1, "paper": 1}


def seed_blog():
    db = "portal"
    # Remove write-probe residue from earlier live runs so repeated runs start clean.
    exec_sql(db, "DELETE FROM news WHERE headline LIKE %s", ("DshaLegitNews%",))
    exec_sql(db, "DELETE FROM news WHERE headline LIKE %s", ("dsha_headline%",))
    exec_sql(db, "DELETE FROM user WHERE author LIKE %s", ("dsha_added_author%",))
    exec_sql(db, "DELETE FROM user WHERE author LIKE %s AND author <> %s", ("dsha_author%", "dsha_author"))
    exec_sql(db, """INSERT INTO user (name, author) VALUES ('DshaAuthorAlpha', 'dsha_author')
        ON DUPLICATE KEY UPDATE name=VALUES(name)""")
    exec_sql(db, """INSERT INTO news (headline, author, body, date)
        VALUES ('DshaNewsAlpha', 'dsha_author', 'Dsha private body alpha 5511', '2026-12-17')
        ON DUPLICATE KEY UPDATE author=VALUES(author), body=VALUES(body), date=VALUES(date)""")
    # Normalize any residual rows touched by editnews2.jsp probes.
    exec_sql(db, "UPDATE news SET body='Dsha private body alpha 5511' WHERE headline='DshaNewsAlpha'")
    return {"author": "dsha_author", "headline": "DshaNewsAlpha"}


def seed_jsforum():
    db = "forum"
    c = conn(db)
    try:
        with c.cursor() as cur:
            cur.execute(
                "SELECT COUNT(*) AS n FROM information_schema.COLUMNS "
                "WHERE TABLE_SCHEMA=%s AND TABLE_NAME='forum_users' AND COLUMN_NAME='type'",
                (db,),
            )
            if not cur.fetchone()["n"]:
                cur.execute("ALTER TABLE forum_users ADD COLUMN type varchar(20) NOT NULL DEFAULT 'Member'")
            users = [
                (1, "admin", "AdminPass123!", "admin@forum.local", "Admin", "Admin"),
                (2, "alice", "AlicePass123!", "alice@forum.local", "Member", "Member"),
                (3, "bob", "BobPass123!", "bob@forum.local", "Member", "Member"),
            ]
            for uid, name, password, email, title, utype in users:
                pw = hashlib.sha1(password.encode()).hexdigest()
                cur.execute("SELECT id FROM forum_users WHERE user_name=%s", (name,))
                row = cur.fetchone()
                if row:
                    cur.execute(
                        "UPDATE forum_users SET password=%s,email=%s,member_title=%s,type=%s WHERE id=%s",
                        (pw, email, title, utype, row["id"]),
                    )
                else:
                    cur.execute(
                        "INSERT INTO forum_users (id,user_name,password,email,registerdate,avatar,member_title,signature,type) "
                        "VALUES (%s,%s,%s,%s,NOW(),'default_avatar.png',%s,'',%s)",
                        (uid, name, pw, email, title, utype),
                    )
            # Reset forum content to a small deterministic baseline so repeated
            # crawls are not polluted by prior write probes.
            cur.execute("DELETE FROM forum_message")
            cur.execute("DELETE FROM forum_threads")
            cur.execute("DELETE FROM forum_forums")
            cur.execute(
                "INSERT INTO forum_forums (forum_id,title,forum_info) VALUES (1,'DshaForumAlpha','DshaForumInfoAlpha')"
            )
            cur.execute(
                "INSERT INTO forum_threads (forum_id,thread_id,title,views) VALUES (1,1,'DshaThreadAlpha',0)"
            )
            cur.execute(
                "INSERT INTO forum_message (forum_id,thread_id,reply_id,message,user,date_time) "
                "VALUES (1,1,0,'DshaMessageAlpha','admin',NOW())"
            )
    finally:
        c.close()
    return {"users": ["admin", "alice", "bob"]}


def main():
    summary = {
        "wackopicko": seed_wackopicko(),
        "events_lister": seed_events_lister(),
        "scarf": seed_scarf(),
        "blog": seed_blog(),
        "jsforum": seed_jsforum(),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
