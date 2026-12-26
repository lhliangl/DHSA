#!/usr/bin/env bash
# Service controller for DHSA revision environment (no root/sudo required).
# Usage: ./ctl.sh {start|stop|restart|status}
set -e

ENV_DIR="/home/lhl/dhsa/env"
PYTHON="/home/lhl/anaconda3/envs/dhsa/bin/python"

mkdir -p "$ENV_DIR/tmp/php56_sessions" "$ENV_DIR/tmp/php82_sessions" \
         "$ENV_DIR/tmp/nginx_body" "$ENV_DIR/tmp/nginx_proxy" \
         "$ENV_DIR/tmp/nginx_fastcgi" "$ENV_DIR/tmp/nginx_uwsgi" \
         "$ENV_DIR/tmp/nginx_scgi" "$ENV_DIR/logs" "$ENV_DIR/mysql_run"

is_running() {
    local pidfile="$1"
    if [ -f "$pidfile" ]; then
        local pid
        pid=$(cat "$pidfile" 2>/dev/null || true)
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            return 0
        fi
    fi
    return 1
}

start_infra() {
    # 1. MySQL 8.0 (127.0.0.1:3307)
    if ! is_running "$ENV_DIR/mysql_run/mysqld.pid"; then
        echo "[start] MySQL 8.0 on 127.0.0.1:3307..."
        setsid /usr/sbin/mysqld --defaults-file="$ENV_DIR/my.cnf" </dev/null >> "$ENV_DIR/logs/mysqld_stdout.log" 2>&1 &
        for i in $(seq 1 30); do
            if mysqladmin --socket="$ENV_DIR/mysql_run/mysqld.sock" -u root -proot ping --silent 2>/dev/null || \
               mysqladmin --socket="$ENV_DIR/mysql_run/mysqld.sock" -u root ping --silent 2>/dev/null; then
                break
            fi
            sleep 0.5
        done
    else
        echo "[ok] MySQL 8.0 already running"
    fi

    # 2. MySQL Proxy (127.0.0.1:3306 + proxy.sock -> 3307)
    if ! is_running "$ENV_DIR/tmp/mysql_proxy.pid"; then
        echo "[start] DHSA MySQL Proxy on 127.0.0.1:3306..."
        setsid "$PYTHON" "$ENV_DIR/proxies/mysql_proxy.py" \
            --listen-host 127.0.0.1 --listen-port 3306 \
            --unix-socket "$ENV_DIR/mysql_run/proxy.sock" \
            --backend-host 127.0.0.1 --backend-port 3307 \
            --log "$ENV_DIR/logs/mysql_proxy.log" \
            --jsonl "$ENV_DIR/logs/mysql_proxy.jsonl" \
            </dev/null >> "$ENV_DIR/logs/mysql_proxy_stdout.log" 2>&1 &
        echo $! > "$ENV_DIR/tmp/mysql_proxy.pid"
        sleep 0.5
    else
        echo "[ok] MySQL Proxy already running"
    fi

    # 3. HTTP Capture Proxy (127.0.0.1:8888)
    if ! is_running "$ENV_DIR/tmp/http_proxy.pid"; then
        echo "[start] DHSA HTTP Proxy on 127.0.0.1:8888..."
        setsid "$PYTHON" "$ENV_DIR/proxies/http_proxy.py" \
            --host 127.0.0.1 --port 8888 \
            --out-dir "$ENV_DIR/logs/http_capture" \
            --jsonl "$ENV_DIR/logs/http_proxy.jsonl" \
            </dev/null >> "$ENV_DIR/logs/http_proxy_stdout.log" 2>&1 &
        echo $! > "$ENV_DIR/tmp/http_proxy.pid"
        sleep 0.3
    else
        echo "[ok] HTTP Proxy already running"
    fi

    # 6. Nginx (8081, 8082, 8083)
    if ! is_running "$ENV_DIR/tmp/nginx.pid"; then
        echo "[start] Nginx on ports 8081, 8082, 8083..."
        /usr/sbin/nginx -c "$ENV_DIR/nginx.conf" -p "$ENV_DIR"
    else
        echo "[ok] Nginx already running"
    fi
}

start_php56() {
    # 4. PHP 5.6 FPM (127.0.0.1:9056)
    if ! is_running "$ENV_DIR/tmp/php56-fpm.pid"; then
        echo "[start] PHP 5.6 FPM on 127.0.0.1:9056..."
        LD_LIBRARY_PATH="$ENV_DIR/php56/lib" setsid "$ENV_DIR/php56/sbin/php-fpm" \
            -c "$ENV_DIR/php56/etc/php.ini" \
            -y "$ENV_DIR/php56/etc/php-fpm.conf" \
            </dev/null >> "$ENV_DIR/logs/php56-fpm-stdout.log" 2>&1 &
        sleep 0.5
    else
        echo "[ok] PHP 5.6 FPM already running"
    fi
}

start_php82() {
    # 5. PHP 8.2 FPM (127.0.0.1:9082)
    if ! is_running "$ENV_DIR/tmp/php82-fpm.pid"; then
        echo "[start] PHP 8.2 FPM on 127.0.0.1:9082..."
        setsid "$ENV_DIR/php82/php-fpm" \
            -c "$ENV_DIR/php82/php.ini" \
            -y "$ENV_DIR/php82/php-fpm.conf" \
            </dev/null >> "$ENV_DIR/logs/php82-fpm-stdout.log" 2>&1 &
        sleep 0.5
    else
        echo "[ok] PHP 8.2 FPM already running"
    fi
}

start_java() {
    # 7. Apache Tomcat 9 (8080: blog, JsForum)
    if ! is_running "$ENV_DIR/tmp/tomcat9.pid"; then
        echo "[start] Apache Tomcat 9 on 127.0.0.1:8080..."
        export CATALINA_PID="$ENV_DIR/tmp/tomcat9.pid"
        export JAVA_HOME="/usr/lib/jvm/java-11-openjdk-amd64"
        setsid "$ENV_DIR/tomcat9_dist/bin/startup.sh" </dev/null >> "$ENV_DIR/logs/tomcat_startup.log" 2>&1
    else
        echo "[ok] Tomcat 9 already running"
    fi

    # 8. RuoYi v4.8.0 (127.0.0.1:8087)
    local ruoyi_jar="/home/lhl/dhsa/modern_apps/RuoYi-4.8.0/ruoyi-admin/target/ruoyi-admin.jar"
    if [ -f "$ruoyi_jar" ] && ! is_running "$ENV_DIR/tmp/ruoyi.pid"; then
        echo "[start] RuoYi v4.8.0 on 127.0.0.1:8087..."
        mkdir -p "$ENV_DIR/tmp/ruoyi_upload"
        setsid java -Xms256m -Xmx512m \
            -Dlogback.configurationFile="$ENV_DIR/ruoyi-logback.xml" \
            -jar "$ruoyi_jar" \
            --server.port=8087 \
            --spring.datasource.druid.master.url="jdbc:mysql://127.0.0.1:3306/ruoyi_v480?useUnicode=true&characterEncoding=utf8&zeroDateTimeBehavior=convertToNull&useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=GMT%2B8" \
            --spring.datasource.druid.master.username=root \
            --spring.datasource.druid.master.password=root \
            --ruoyi.profile="$ENV_DIR/tmp/ruoyi_upload" \
            --ruoyi.demoEnabled=false \
            --shiro.user.captchaEnabled=false \
            --logging.config="$ENV_DIR/ruoyi-logback.xml" \
            </dev/null >> "$ENV_DIR/logs/ruoyi.log" 2>&1 &
        echo $! > "$ENV_DIR/tmp/ruoyi.pid"
    elif [ -f "$ruoyi_jar" ]; then
        echo "[ok] RuoYi v4.8.0 already running"
    fi
}

start_all() {
    start_infra
    start_php56
    start_php82
    start_java
}

stop_all() {
    if is_running "$ENV_DIR/tmp/tomcat9.pid"; then
        export CATALINA_PID="$ENV_DIR/tmp/tomcat9.pid"
        "$ENV_DIR/tomcat9_dist/bin/shutdown.sh" -force >/dev/null 2>&1 || true
        rm -f "$ENV_DIR/tmp/tomcat9.pid"
    fi
    if is_running "$ENV_DIR/tmp/nginx.pid"; then
        /usr/sbin/nginx -c "$ENV_DIR/nginx.conf" -p "$ENV_DIR" -s stop >/dev/null 2>&1 || true
    fi
    for pf in ruoyi.pid php82-fpm.pid php56-fpm.pid http_proxy.pid mysql_proxy.pid; do
        if is_running "$ENV_DIR/tmp/$pf"; then
            kill "$(cat "$ENV_DIR/tmp/$pf")" 2>/dev/null || true
            rm -f "$ENV_DIR/tmp/$pf"
        fi
    done
    if is_running "$ENV_DIR/mysql_run/mysqld.pid"; then
        kill "$(cat "$ENV_DIR/mysql_run/mysqld.pid")" 2>/dev/null || true
        sleep 1
    fi
    echo "[stop] All services stopped."
}

status_all() {
    for pair in \
        "MySQL-8.0:$ENV_DIR/mysql_run/mysqld.pid" \
        "MySQL-Proxy:$ENV_DIR/tmp/mysql_proxy.pid" \
        "HTTP-Proxy:$ENV_DIR/tmp/http_proxy.pid" \
        "PHP5.6-FPM:$ENV_DIR/tmp/php56-fpm.pid" \
        "PHP8.2-FPM:$ENV_DIR/tmp/php82-fpm.pid" \
        "Nginx:$ENV_DIR/tmp/nginx.pid" \
        "Tomcat-9:$ENV_DIR/tmp/tomcat9.pid" \
        "RuoYi-4.8.0:$ENV_DIR/tmp/ruoyi.pid"; do
        name="${pair%%:*}"
        pf="${pair#*:}"
        if is_running "$pf"; then
            printf "  %-14s RUNNING (pid %s)\n" "$name" "$(cat "$pf")"
        else
            printf "  %-14s STOPPED\n" "$name"
        fi
    done
}

case "${1:-status}" in
    start)   start_all; status_all ;;
    start-php56) stop_all; start_infra; start_php56; status_all ;;
    start-java)  stop_all; start_infra; start_java; status_all ;;
    start-php82) stop_all; start_infra; start_php82; status_all ;;
    stop)    stop_all ;;
    restart) stop_all; sleep 1; start_all; status_all ;;
    status)  status_all ;;
    *)       echo "Usage: $0 {start|start-php56|start-java|start-php82|stop|restart|status}" ; exit 1 ;;
esac
