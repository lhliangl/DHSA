<?php
// Temporary ground-truth side-channel header for HTTP-SQL concurrency evaluation.
// Exposes the single-threaded PHP-FPM worker PID so each SQL query captured on a
// MySQL connection opened by that worker PID can be attributed with 100% accuracy.
// Stripped completely before any data is passed to dhsa.matcher.match_events().
if (!headers_sent()) {
    header('X-DHSA-GT-Pid: ' . getmypid());
}
