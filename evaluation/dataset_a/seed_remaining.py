"""Seed the remaining six Dataset A live targets (idempotent)."""
from __future__ import annotations

import hashlib
import json
import time

import pymysql

SOCKET = "/home/lhl/dhsa/env/mysql_run/mysqld.sock"


def conn(db=None):
    return pymysql.connect(unix_socket=SOCKET, user="root", password="root", database=db,
                           autocommit=True, charset="utf8mb4",
                           cursorclass=pymysql.cursors.DictCursor)


def ex(db, sql, args=None):
    c = conn(db)
    try:
        with c.cursor() as cur:
            cur.execute(sql, args or ())
            return cur.lastrowid
    finally:
        c.close()


def seed_phpoll():
    db = "phpoll"
    p = "test"
    ex(db, f"""CREATE TABLE IF NOT EXISTS `phpoll_{p}_configurazione` (
      id int(10) unsigned NOT NULL auto_increment,
      max_voti int(10) unsigned NOT NULL DEFAULT 5,
      titolo_posizione varchar(100) NOT NULL DEFAULT 'position',
      titolo_tipologia varchar(100) NOT NULL DEFAULT 'candidate',
      titolo_punteggio varchar(100) NOT NULL DEFAULT 'score',
      login varchar(100) NOT NULL DEFAULT 'admin',
      password varchar(100) NOT NULL DEFAULT 'admin',
      risultati_pixel int(10) unsigned NOT NULL DEFAULT 200,
      intervallo_tempo int(10) unsigned NOT NULL DEFAULT 0,
      barra1r int(10) unsigned NOT NULL DEFAULT 0, barra1g int(10) unsigned NOT NULL DEFAULT 0, barra1b int(10) unsigned NOT NULL DEFAULT 0,
      barra2r int(10) unsigned NOT NULL DEFAULT 0, barra2g int(10) unsigned NOT NULL DEFAULT 0, barra2b int(10) unsigned NOT NULL DEFAULT 0,
      barra3r int(10) unsigned NOT NULL DEFAULT 0, barra3g int(10) unsigned NOT NULL DEFAULT 0, barra3b int(10) unsigned NOT NULL DEFAULT 0,
      barra4r int(10) unsigned NOT NULL DEFAULT 0, barra4g int(10) unsigned NOT NULL DEFAULT 0, barra4b int(10) unsigned NOT NULL DEFAULT 0,
      percorso_link varchar(100) NOT NULL DEFAULT '',
      domini text NOT NULL, messaggio_domini text NOT NULL, messaggio_giavotato text NOT NULL,
      messaggio_sgamo text NOT NULL, messaggio_ip text NOT NULL, oggetto_email text NOT NULL,
      messaggio_conferma_mail text NOT NULL, testo_email text NOT NULL, valid_email text NOT NULL,
      testo_submit text NOT NULL,
      PRIMARY KEY (id)) ENGINE=MyISAM DEFAULT CHARSET=utf8mb4""")
    # older databases may miss columns; caller can recreate if needed
    ex(db, f"""CREATE TABLE IF NOT EXISTS `phpoll_{p}_band` (
      id int(10) unsigned NOT NULL auto_increment,
      nome_band text NOT NULL, voti int(10) unsigned NOT NULL DEFAULT 0,
      PRIMARY KEY (id)) ENGINE=MyISAM DEFAULT CHARSET=utf8mb4""")
    ex(db, f"""CREATE TABLE IF NOT EXISTS `phpoll_{p}_voti` (
      id int(10) unsigned NOT NULL auto_increment,
      ip varchar(45) NOT NULL DEFAULT '', band_votate text NOT NULL,
      timestamp int(11) NOT NULL DEFAULT 0, votato varchar(100) NOT NULL,
      email varchar(100) NOT NULL, browser varchar(100) NOT NULL DEFAULT '',
      PRIMARY KEY (id)) ENGINE=MyISAM DEFAULT CHARSET=utf8mb4""")
    ex(db, f"DELETE FROM phpoll_{p}_configurazione")
    ex(db, f"""INSERT INTO phpoll_{p}_configurazione
      (id,max_voti,titolo_posizione,titolo_tipologia,titolo_punteggio,login,password,
       risultati_pixel,intervallo_tempo,percorso_link,domini,messaggio_domini,
       messaggio_giavotato,messaggio_sgamo,messaggio_ip,oggetto_email,
       messaggio_conferma_mail,testo_email,valid_email,testo_submit)
      VALUES (1,5,'position','candidate','score','admin','admin',200,0,'','','','','','','','','','','SUBMIT')""")
    ex(db, f"DELETE FROM phpoll_{p}_band")
    ex(db, f"INSERT INTO phpoll_{p}_band (id,nome_band,voti) VALUES (1,'DshaCandidateAlpha',7),(2,'DshaCandidateBeta',3)")
    ex(db, f"DELETE FROM phpoll_{p}_voti")
    return {"prepoll": p, "config_id": 1}


def seed_calendar():
    db = "calendar"
    p = "phpc_"
    tables = {
        "events": """`eid` int(11) unsigned NOT NULL auto_increment, `cid` int(11) unsigned NOT NULL,
          `owner` int(11) unsigned NOT NULL default 0, `subject` varchar(255) NOT NULL,
          `description` text NOT NULL, `readonly` tinyint(1) NOT NULL default 0,
          `catid` int(11) unsigned default NULL,
          `ctime` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP, `mtime` timestamp NULL DEFAULT NULL,
          PRIMARY KEY (`eid`)""",
        "occurrences": """`oid` int(11) unsigned NOT NULL auto_increment, `eid` int(11) unsigned NOT NULL,
          `start_date` date default NULL, `end_date` date default NULL,
          `start_ts` timestamp NULL default NULL, `end_ts` timestamp NULL default NULL,
          `time_type` tinyint(4) NOT NULL default '0', PRIMARY KEY (`oid`), KEY `eid` (`eid`)""",
        "users": """`uid` int(11) unsigned NOT NULL auto_increment, `username` varchar(32) NOT NULL,
          `password` varchar(32) NOT NULL default '', `admin` tinyint(4) NOT NULL DEFAULT '0',
          `password_editable` tinyint(1) NOT NULL DEFAULT '1', `timezone` varchar(255) DEFAULT NULL,
          `language` varchar(255) DEFAULT NULL, `gid` int(11), PRIMARY KEY (`uid`),
          UNIQUE KEY `username` (`username`)""",
        "groups": """`gid` int(11) NOT NULL AUTO_INCREMENT, `cid` int(11), `name` varchar(255) DEFAULT NULL, PRIMARY KEY (`gid`)""",
        "user_groups": """`gid` int(11), `uid` int(11)""",
        "logins": """`uid` int(11) unsigned NOT NULL, `series` char(43) NOT NULL,
          `token` char(43) NOT NULL, `atime` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
          PRIMARY KEY (`uid`, `series`)""",
        "permissions": """`cid` int(11) unsigned NOT NULL, `uid` int(11) unsigned NOT NULL,
          `read` tinyint(1) NOT NULL, `write` tinyint(1) NOT NULL, `readonly` tinyint(1) NOT NULL,
          `modify` tinyint(1) NOT NULL, `admin` tinyint(1) NOT NULL, UNIQUE KEY `cid` (`cid`,`uid`)""",
        "calendars": """`cid` int(11) unsigned NOT NULL auto_increment, `hours_24` tinyint(1) NOT NULL DEFAULT 0,
          `date_format` tinyint(1) NOT NULL DEFAULT 0, `week_start` tinyint(1) NOT NULL DEFAULT 0,
          `subject_max` smallint(5) unsigned NOT NULL DEFAULT 50, `events_max` tinyint(4) unsigned NOT NULL DEFAULT 8,
          `title` varchar(255) NOT NULL DEFAULT 'PHP-Calendar', `anon_permission` tinyint(1) NOT NULL DEFAULT 1,
          `timezone` varchar(255) DEFAULT NULL, `language` varchar(255) DEFAULT NULL,
          `theme` varchar(255) DEFAULT NULL, PRIMARY KEY (`cid`)""",
        "categories": """`catid` int(11) unsigned NOT NULL auto_increment, `cid` int(11) unsigned NOT NULL,
          `gid` int(11) unsigned DEFAULT NULL, `name` varchar(255) NOT NULL,
          `text_color` varchar(255) default NULL, `bg_color` varchar(255) default NULL,
          PRIMARY KEY (`catid`), KEY `cid` (`cid`)""",
        "version": """`version` SMALLINT unsigned NOT NULL DEFAULT '1'""",
    }
    for suffix, cols in tables.items():
        ex(db, f"CREATE TABLE IF NOT EXISTS `{p}{suffix}` ({cols}) ENGINE=MyISAM DEFAULT CHARSET=utf8")
    ex(db, "DELETE FROM phpc_version")
    ex(db, "INSERT INTO phpc_version VALUES (1)")
    ex(db, "DELETE FROM phpc_users")
    admin_pw = hashlib.md5(b"AdminPass123!").hexdigest()
    alice_pw = hashlib.md5(b"AlicePass123!").hexdigest()
    ex(db, "INSERT INTO phpc_users (uid,username,password,admin,password_editable) VALUES (1,'admin',%s,1,1)", (admin_pw,))
    ex(db, "INSERT INTO phpc_users (uid,username,password,admin,password_editable) VALUES (2,'alice',%s,0,1)", (alice_pw,))
    ex(db, "DELETE FROM phpc_calendars")
    ex(db, "INSERT INTO phpc_calendars (cid,hours_24,date_format,week_start,subject_max,events_max,title,anon_permission,timezone,language,theme) VALUES (1,0,0,0,50,8,'DshaPublicCalendar',1,'UTC','en_US','default'),(2,0,0,0,50,8,'DshaPrivateCalendar',0,'UTC','en_US','default')")
    ex(db, "DELETE FROM phpc_permissions")
    ex(db, "INSERT INTO phpc_permissions (cid,uid,`read`,`write`,`readonly`,`modify`,`admin`) VALUES (1,1,1,1,0,1,1),(1,2,1,1,0,1,0)")
    ex(db, "DELETE FROM phpc_events")
    ex(db, "INSERT INTO phpc_events (eid,cid,owner,subject,description,readonly) VALUES (1,1,1,'DshaEventAlpha','DshaEventSecretAlpha',1),(2,2,1,'DshaPrivateEventAlpha','DshaPrivateEventSecretAlpha',1),(3,1,2,'DshaAliceEventAlpha','DshaAliceEventDescAlpha',0)")
    ex(db, "DELETE FROM phpc_occurrences")
    ex(db, "INSERT INTO phpc_occurrences (oid,eid,start_date,end_date,start_ts,end_ts,time_type) VALUES (1,1,'2026-12-20','2026-12-20','2026-12-20 10:00:00','2026-12-20 11:00:00',0),(2,2,'2026-12-25','2026-12-25','2026-12-25 14:00:00','2026-12-25 15:00:00',0),(3,3,'2026-12-21','2026-12-21','2026-12-21 09:00:00','2026-12-21 10:00:00',0)")
    ex(db, "DELETE FROM phpc_categories")
    ex(db, "INSERT INTO phpc_categories (catid,cid,gid,name,text_color,bg_color) VALUES (1,1,NULL,'DshaCategoryAlpha','#000000','#FFFFFF'),(2,2,NULL,'DshaPrivateCategoryBeta','#111111','#EEEEEE')")
    ex(db, "DELETE FROM phpc_groups")
    ex(db, "INSERT INTO phpc_groups (gid,cid,name) VALUES (1,2,'DshaPrivateGroupBeta')")
    ex(db, "DELETE FROM phpc_user_groups")
    return {"users": [1, 2], "event": 1, "occurrence": 1}


def seed_phpns():
    db = "phpns"
    p = "phpns_"
    schemas = {
        "articles": """`id` int(25) NOT NULL auto_increment, `article_title` varchar(100) NOT NULL,
          `article_subtitle` varchar(100) NOT NULL, `article_author` varchar(100) NOT NULL,
          `article_cat` varchar(15) NOT NULL, `article_text` varchar(20000) NOT NULL,
          `article_exptext` varchar(20000) NOT NULL, `article_imgid` varchar(100) NOT NULL,
          `allow_comments` varchar(1) NOT NULL, `start_date` varchar(15) NOT NULL,
          `end_date` varchar(15) NOT NULL, `active` varchar(1) NOT NULL,
          `approved` varchar(1) NOT NULL, `timestamp` varchar(15) NOT NULL,
          `ip` varchar(15) NOT NULL, PRIMARY KEY (`id`), KEY `article_title` (`article_title`,`timestamp`)""",
        "banlist": """`id` int(10) NOT NULL auto_increment, `ip` varchar(15) NOT NULL,
          `banned_by` varchar(20) NOT NULL, `reason` varchar(5000) NOT NULL,
          `timestamp` varchar(12) NOT NULL, PRIMARY KEY (`id`)""",
        "categories": """`id` int(15) NOT NULL auto_increment, `cat_name` varchar(100) NOT NULL,
          `cat_parent` varchar(10000) NOT NULL, `cat_author` varchar(100) NOT NULL,
          `cat_desc` varchar(1000) NOT NULL, `timestamp` varchar(15) NOT NULL,
          `ip` varchar(15) NOT NULL, PRIMARY KEY (`id`)""",
        "comments": """`id` int(25) NOT NULL auto_increment, `article_id` varchar(25) NOT NULL,
          `comment_text` varchar(1000) NOT NULL, `website` varchar(100) NOT NULL,
          `comment_author` varchar(20) NOT NULL, `timestamp` varchar(15) NOT NULL,
          `approved` varchar(1) NOT NULL, `ip` varchar(15) NOT NULL, PRIMARY KEY (`id`)""",
        "cookielog": """`id` int(20) NOT NULL auto_increment, `user_id` varchar(15) NOT NULL,
          `rank_id` varchar(15) NOT NULL, `cookie_id` varchar(32) NOT NULL,
          `timestamp` varchar(15) NOT NULL, `ip` varchar(15) NOT NULL, PRIMARY KEY (`id`), KEY `user_id` (`user_id`)""",
        "gconfig": """`id` int(5) NOT NULL auto_increment, `name` varchar(100) NOT NULL,
          `v1` varchar(17) NOT NULL, `v2` varchar(10) NOT NULL, `v3` varchar(1000) NOT NULL,
          PRIMARY KEY (`id`)""",
        "images": """`id` int(15) NOT NULL auto_increment, `user_id` varchar(15) NOT NULL,
          `image_filepath` varchar(500) NOT NULL, `alt_description` varchar(100) NOT NULL,
          `timestamp` varchar(15) NOT NULL, `ip` varchar(15) NOT NULL, PRIMARY KEY (`id`), KEY `user_id` (`user_id`)""",
        "ranks": """`id` int(15) NOT NULL auto_increment, `rank_title` varchar(100) NOT NULL,
          `rank_desc` varchar(1000) NOT NULL, `rank_author` varchar(100) NOT NULL,
          `permissions` varchar(100) NOT NULL, `timestamp` varchar(15) NOT NULL, PRIMARY KEY (`id`)""",
        "syslog": """`id` int(24) NOT NULL auto_increment, `task` varchar(20) NOT NULL,
          `description` varchar(200) NOT NULL, `user` int(5) NOT NULL, `page` varchar(120) NOT NULL,
          `timestamp` varchar(12) NOT NULL, PRIMARY KEY (`id`)""",
        "templates": """`id` int(15) NOT NULL auto_increment, `template_name` varchar(100) NOT NULL,
          `template_desc` varchar(1000) NOT NULL, `template_author` varchar(100) NOT NULL,
          `timestamp` varchar(15) NOT NULL, `html_article` varchar(5000) NOT NULL,
          `html_comment` varchar(5000) NOT NULL, `html_form` varchar(5000) NOT NULL,
          `html_pagination` varchar(5000) NOT NULL, `template_selected` varchar(1) NOT NULL,
          PRIMARY KEY (`id`)""",
        "themes": """`id` int(10) NOT NULL auto_increment, `theme_name` varchar(100) NOT NULL,
          `theme_author` varchar(100) NOT NULL, `theme_dir` varchar(200) NOT NULL,
          `base_dir` varchar(50) NOT NULL, `timestamp` varchar(15) NOT NULL,
          `theme_selected` varchar(1) NOT NULL, `permissions` varchar(10000) NOT NULL,
          PRIMARY KEY (`id`)""",
        "userlogin": """`id` int(20) NOT NULL auto_increment, `username` varchar(15) NOT NULL,
          `rank_id` varchar(15) NOT NULL, `timestamp` varchar(15) NOT NULL, `ip` varchar(15) NOT NULL,
          PRIMARY KEY (`id`), KEY `user_id` (`username`)""",
        "users": """`id` int(15) NOT NULL auto_increment, `user_name` varchar(100) NOT NULL,
          `full_name` varchar(150) NOT NULL, `email` varchar(100) NOT NULL,
          `password` varchar(40) NOT NULL, `timestamp` varchar(15) NOT NULL, `ip` varchar(15) NOT NULL,
          `msn` varchar(100) NOT NULL, `aim` varchar(100) NOT NULL, `yahoo` varchar(100) NOT NULL,
          `skype` varchar(100) NOT NULL, `display_picture` varchar(150) NOT NULL,
          `rank_id` varchar(15) NOT NULL, PRIMARY KEY (`id`)""",
    }
    for suffix, cols in schemas.items():
        ex(db, f"CREATE TABLE IF NOT EXISTS `{p}{suffix}` ({cols}) ENGINE=InnoDB DEFAULT CHARSET=latin1")
    now = str(int(time.time()))
    for t in ("ranks", "users", "articles", "comments", "categories", "gconfig", "themes", "templates", "userlogin", "cookielog", "syslog", "banlist"):
        ex(db, f"DELETE FROM {p}{t}")
    ex(db, f"INSERT INTO {p}ranks (id,rank_title,rank_desc,rank_author,permissions,timestamp) VALUES "
          f"(1,'Administrators','Full access','admin','1,1,1,1,1,1,1,1,1,1,1,1','{now}'),"
          f"(2,'Regular','Regular user','admin','0,0,0,0,1,0,0,0,0,0,0,0','{now}'),"
          f"(3,'Editors','Content editor','admin','0,0,0,0,1,0,0,1,1,0,1,1','{now}')")
    for uid, name, full, email, pw, rank in (
        (1, "admin", "Admin Dsha", "admin@phpns.local", "AdminPass123!", "1"),
        (2, "alice", "Alice Dsha", "alice@phpns.local", "AlicePass123!", "2"),
        (3, "bob", "Bob Dsha", "bob@phpns.local", "BobPass123!", "2"),
        (4, "editor1", "EditorOne Dsha", "editor1@phpns.local", "Editor1Pass123!", "3"),
        (5, "editor2", "EditorTwo Dsha", "editor2@phpns.local", "Editor2Pass123!", "3"),
    ):
        ex(db, f"""INSERT INTO {p}users (id,user_name,full_name,email,password,timestamp,ip,msn,aim,yahoo,skype,display_picture,rank_id)
            VALUES (%s,%s,%s,%s,%s,%s,'127.0.0.1','','','','','',%s)""",
           (uid, name, full, email, hashlib.sha1(pw.encode()).hexdigest(), now, rank))
    ex(db, f"INSERT INTO {p}categories (id,cat_name,cat_parent,cat_author,cat_desc,timestamp,ip) VALUES (1,'Site news','','admin','Dsha category','{now}','127.0.0.1')")
    ex(db, f"""INSERT INTO {p}articles
        (id,article_title,article_subtitle,article_author,article_cat,article_text,article_exptext,article_imgid,
         allow_comments,start_date,end_date,active,approved,timestamp,ip)
        VALUES (1,'DshaArticleAlpha','Sub','admin','1','DshaArticleBodyAlpha','DshaExcerptAlpha','', '1','','','1','1','%s','127.0.0.1'),
               (2,'DshaUnapprovedArticle','Sub2','bob','1','DshaUnapprovedBody','Excerpt2','', '1','','','0','0','%s','127.0.0.1'),
               (3,'DshaEditor1Article','Sub3','editor1','1','DshaEditor1SecretBody','Excerpt3','', '1','','','1','1','%s','127.0.0.1'),
               (4,'DshaEditor2Article','Sub4','editor2','1','DshaEditor2SecretBody','Excerpt4','', '1','','','1','1','%s','127.0.0.1')""" % (now, now, now, now))
    ex(db, f"""INSERT INTO {p}comments (id,article_id,comment_text,website,comment_author,timestamp,approved,ip)
        VALUES (1,'1','DshaCommentSecretAlpha','','alice','%s','1','127.0.0.1'),
               (2,'1','DshaUnapprovedCommentAlpha','','bob','%s','0','127.0.0.1')""" % (now, now))
    gc = [
        ("siteonline", "0", "0", "0"), ("def_rsslimit", "", "", "3"),
        ("def_rssorder", "desc", "", ""), ("def_items_per_page", "10", "", ""),
        ("def_rsstitle", "", "", "phpns rss feed"),
        ("def_rssdesc", "", "", "An RSS feed from phpns articles."),
        ("def_rssenabled", "1", "", ""), ("def_limit", "10", "", ""),
        ("def_order", "desc", "", ""), ("def_offset", "0", "", ""),
        ("timestamp_format", "", "", "l F d, Y g:i a"),
        ("def_comlimit", "", "", "100000"), ("def_comenabled", "1", "", ""),
        ("def_comorder", "asc", "", ""),
        ("global_message", "", "", "Welcome to the phpns admin panel!"),
        ("wysiwyg", "no", "", ""), ("sys_time_format", "l F d, Y g:i a", "", ""),
        ("line", "yes", "", ""),
    ]
    for name, v1, v2, v3 in gc:
        ex(db, f"INSERT INTO {p}gconfig (name,v1,v2,v3) VALUES (%s,%s,%s,%s)", (name, v1, v2, v3))
    ex(db, f"""INSERT INTO {p}themes (id,theme_name,theme_author,theme_dir,base_dir,timestamp,theme_selected,permissions)
        VALUES (1,'default','phpns team','themes/default/','default','{now}','1','')""")
    comment_tpl = "<div class='comment'>{comment} by {author}</div>"
    ex(db, f"""INSERT INTO {p}templates (id,template_name,template_desc,template_author,timestamp,html_article,html_comment,html_form,html_pagination,template_selected)
        VALUES (1,'Default','Default template','phpns-team','{now}','',%s,'','','1')""", (comment_tpl,))
    return {"users": [1, 2, 3], "articles": [1, 2], "comments": [1, 2]}


def main():
    out = {}
    out["phpoll"] = seed_phpoll()
    out["calendar"] = seed_calendar()
    out["phpns"] = seed_phpns()
    print(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
