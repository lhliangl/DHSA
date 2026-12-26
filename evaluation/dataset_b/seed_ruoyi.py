#!/usr/bin/env python3
"""Idempotently seed RuoYi v4.8.0 test roles and users for DHSA evaluation."""

import hashlib
import json
import pymysql

SOCKET = "/home/lhl/dhsa/env/mysql_run/mysqld.sock"


def ry_hash(login_name: str, password: str, salt: str) -> str:
    return hashlib.md5(f"{login_name}{password}{salt}".encode("utf-8")).hexdigest()


def seed_ruoyi() -> dict:
    conn = pymysql.connect(unix_socket=SOCKET, user="root", password="root", database="ruoyi_v480", autocommit=True)
    with conn.cursor() as cur:
        # Clean previous test entities
        cur.execute("DELETE FROM sys_user_role WHERE user_id IN (101, 102, 103, 104)")
        cur.execute("DELETE FROM sys_role_menu WHERE role_id IN (10, 11)")
        cur.execute("DELETE FROM sys_role_dept WHERE role_id IN (10, 11)")
        cur.execute("DELETE FROM sys_user WHERE user_id IN (101, 102, 103, 104)")
        cur.execute("DELETE FROM sys_role WHERE role_id IN (10, 11)")

        # Role 10: minimal authenticated user (NO system:user / system:role / system:dept permissions)
        cur.execute(
            """INSERT INTO sys_role (role_id, role_name, role_key, role_sort, data_scope, status, del_flag, create_by, create_time, remark)
               VALUES (10, '受限普通用户', 'limited_user', 10, '5', '0', '0', 'admin', NOW(), 'DHSA VPEV test role')"""
        )
        # Role 11: department manager (data_scope='3' own dept only, granted system:user:view/list/edit/resetPwd)
        cur.execute(
            """INSERT INTO sys_role (role_id, role_name, role_key, role_sort, data_scope, status, del_flag, create_by, create_time, remark)
               VALUES (11, '测试部门主管', 'dept_mgr', 11, '3', '0', '0', 'admin', NOW(), 'DHSA HPEV data-scope role')"""
        )
        for menu_id in (1, 100, 1000, 1002, 1006):
            cur.execute("INSERT INTO sys_role_menu (role_id, menu_id) VALUES (11, %s)", (menu_id,))

        users = [
            # user_id, dept_id, login_name, user_name, email, phone, salt, password, role_id
            (101, 105, "lowuser", "低权访客", "lowuser@ruoyi.local", "15800000101", "a1b2c3", "LowPass123!", 10),
            (102, 105, "deptmgr", "测试部主管", "deptmgr@ruoyi.local", "15800000102", "d4e5f6", "MgrPass123!", 11),
            (103, 103, "alice_rd", "研发核心员工8812", "alice_rd_8812@corp.local", "13899008812", "g7h8i9", "AlicePass123!", 10),
            (104, 105, "bob_qa", "测试部员工8815", "bob_qa_8815@corp.local", "13899008815", "j1k2l3", "BobPass123!", 10),
        ]
        for uid, dept_id, login, uname, email, phone, salt, pw, role_id in users:
            pw_hash = ry_hash(login, pw, salt)
            cur.execute(
                """INSERT INTO sys_user
                   (user_id, dept_id, login_name, user_name, user_type, email, phonenumber, sex, avatar, password, salt, status, del_flag, create_by, create_time, remark)
                   VALUES (%s, %s, %s, %s, '00', %s, %s, '0', '', %s, %s, '0', '0', 'admin', NOW(), 'DHSA eval user')""",
                (uid, dept_id, login, uname, email, phone, pw_hash, salt),
            )
            cur.execute("INSERT INTO sys_user_role (user_id, role_id) VALUES (%s, %s)", (uid, role_id))
    conn.close()
    return {
        "users": {"admin": 1, "lowuser": 101, "deptmgr": 102, "alice_rd": 103, "bob_qa": 104},
        "roles": {"admin": 1, "common": 2, "limited_user": 10, "dept_mgr": 11},
        "depts": {"rd": 103, "qa": 105},
    }


if __name__ == "__main__":
    print(json.dumps(seed_ruoyi(), ensure_ascii=False, indent=2))
