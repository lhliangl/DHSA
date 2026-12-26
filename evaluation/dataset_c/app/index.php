<?php
declare(strict_types=1);

// Dataset C has a closed set of synthetic actors, input tuples and effects.
const FIXTURES = __DIR__ . '/fixtures.json';
const TEXT = 'text/plain; charset=utf-8';
const HTML = 'text/html; charset=utf-8';
const JSON_TYPE = 'application/json; charset=utf-8';

function database(bool $foundRows = false): PDO
{
    return new PDO(
        'mysql:host=127.0.0.1;port=3306;dbname=dhsa_oracle_bench;charset=utf8mb4',
        'root',
        'root',
        [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
            PDO::MYSQL_ATTR_FOUND_ROWS => $foundRows,
        ]
    );
}

function statement(PDO $db, string $sql, array $values = []): PDOStatement
{
    $stmt = $db->prepare($sql);
    foreach ($values as $i => $value) {
        $stmt->bindValue($i + 1, $value, is_int($value) ? PDO::PARAM_INT : PDO::PARAM_STR);
    }
    $stmt->execute();
    return $stmt;
}

function authenticate(PDO $db, string $username, string $password): ?array
{
    $row = statement($db,
        'SELECT id, username, role, password_hash FROM users WHERE username = ?', [$username]
    )->fetch();
    if (!$row || !password_verify($password, $row['password_hash'])) {
        return null;
    }
    return ['user_id' => (int)$row['id'], 'username' => $row['username'], 'role' => $row['role']];
}

function escapeHtml(string $text): string
{
    return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function readFixture(?PDO $db, string $ep, array $params, int $uid, bool $admin): array
{
    $id = (int)($params['id'] ?? 0);
    switch ($ep) {
        case 'r12':
        case 'r13':
            $row = statement($db,
                'SELECT r.id, r.title, d.name, d.secret_budget FROM records r
                 JOIN departments d ON d.manager_id = r.owner_id WHERE r.id = 103'
            )->fetch();
            if ($ep === 'r13' && !$admin) {
                return [200, HTML, '<p>Admin privileges required</p>'];
            }
            return [200, JSON_TYPE, json_encode($row, JSON_THROW_ON_ERROR)];

        case 'r14':
        case 'r15':
            $sql = $ep === 'r14'
                ? 'SELECT COUNT(*) AS cnt, SUM(salary) AS total_salary FROM records WHERE is_public = 0'
                : 'SELECT COUNT(*) AS cnt, SUM(is_public) AS pub_cnt FROM records WHERE is_public = 1';
            $row = statement($db, $sql)->fetch();
            return [200, JSON_TYPE, json_encode(array_map('intval', $row), JSON_THROW_ON_ERROR)];

        case 'r16':
        case 'r18':
        case 'r19':
            $row = statement($db, 'SELECT id, title, content FROM admin_reports')->fetch();
            if ($ep === 'r16') {
                return [200, TEXT, substr($row['content'], 0, 12) . '...'];
            }
            $message = $ep === 'r19' && !$admin
                ? 'Access restricted to administrators' : escapeHtml($row['content']);
            return [200, HTML, '<h1>Quarterly Review</h1><p>' . $message . '</p>'];

        case 'r17':
            $row = statement($db, 'SELECT id, title, public_summary FROM departments WHERE id = 1')->fetch();
            return [200, JSON_TYPE, json_encode($row, JSON_THROW_ON_ERROR)];

        case 'r20':
        case 'r20_unicode':
        case 'r20_html_attr':
            $row = statement($db, 'SELECT id, owner_id, secret_note FROM records WHERE id = ?', [$id])->fetch();
            $note = $row['secret_note'];
            return match ($ep) {
                'r20' => [200, TEXT, rawurlencode($note)],
                'r20_unicode' => [200, JSON_TYPE, json_encode(['note' => $note], JSON_THROW_ON_ERROR)],
                'r20_html_attr' => [200, HTML, '<input type="hidden" data-note="' . escapeHtml($note) . '">'],
            };

        case 'r21':
            $row = statement($db,
                'SELECT id, title, status FROM records WHERE id = ? AND is_public = 1', [$id]
            )->fetch();
            if (!$row) {
                return [404, TEXT, 'Not found'];
            }
            // The portal shares R09's seed between runs. Capture resets R21 to the short title.
            $title = escapeHtml($row['title'] === 'Shared notice' ? 'Notice' : $row['title']);
            $status = escapeHtml($row['status']);
            return [200, HTML, "<article><h2>$title</h2><p>Status: $status</p></article>"];

        case 'r22':
            $row = statement($db,
                'SELECT COUNT(*) AS pub_records, SUM(is_public) AS pub_flag FROM records WHERE is_public = 1'
            )->fetch();
            return [200, JSON_TYPE, json_encode(array_map('intval', $row), JSON_THROW_ON_ERROR)];

        case 'r23':
            $row = statement($db,
                'SELECT id, owner_id, title, status, secret_note FROM records WHERE id = ?', [$id]
            )->fetch();
            if (!$row) {
                return [404, TEXT, 'Not found'];
            }
            return [200, JSON_TYPE, json_encode([
                'ok' => true, 'resource' => 'document', 'record_id' => $row['id'], 'section' => 'workspace',
                'summary' => (int)$row['owner_id'] === $uid ? $row['secret_note'] : 'Workspace content withheld',
                'state' => $row['status'], 'owner_scope' => 'workspace',
            ], JSON_THROW_ON_ERROR)];

        case 'r24':
        case 'r28':
            $report = statement($db, 'SELECT id, title, content FROM admin_reports')->fetch();
            if (!$report) {
                return [404, TEXT, 'Not found'];
            }
            if ($ep === 'r28') {
                return [200, 'image/png', file_get_contents(__DIR__ . '/assets/victim_secret.png')];
            }
            return [200, JSON_TYPE, json_encode([
                'ok' => true, 'module' => 'executive_reports', 'report_id' => $report['id'],
                'visibility' => 'internal', 'excerpt' => $admin ? $report['content'] : 'Management summary withheld',
                'format' => 'standard',
            ], JSON_THROW_ON_ERROR)];

        case 'r25':
            $row = statement($db,
                'SELECT id, owner_id, title, secret_note FROM records WHERE id = ?', [$id]
            )->fetch();
            if (!$row) {
                return [404, TEXT, 'Not found'];
            }
            unset($row['owner_id']);
            return [200, JSON_TYPE, json_encode([
                'meta' => ['ok' => true], 'data' => ['record' => $row],
            ], JSON_THROW_ON_ERROR)];

        case 'r26':
            $rows = statement($db, 'SELECT id, name, title, secret_budget FROM departments ORDER BY id')->fetchAll();
            return [200, JSON_TYPE, json_encode($rows, JSON_THROW_ON_ERROR)];

        case 'r27':
            $row = statement($db,
                'SELECT r.id, r.title, r.secret_note, u.username FROM records r
                 JOIN users u ON u.id = r.owner_id WHERE r.id = ?', [$id]
            )->fetch();
            return $row ? [200, JSON_TYPE, json_encode($row, JSON_THROW_ON_ERROR)] : [404, TEXT, 'Not found'];
    }
    if ($ep === 'r11') {
        $row = statement($db,
            'SELECT id, owner_id, title, secret_note, status FROM records WHERE id = ?', [$id]
        )->fetch();
        if (!$row) {
            return [404, TEXT, 'Not found'];
        }
        // Subsequent business-logic validation: published documents are restricted
        // to their owner; drafts are treated as shared workspace documents.
        if ($row['status'] === 'published' && (int)$row['owner_id'] !== $uid) {
            return [403, TEXT, 'Access Denied'];
        }
        return [200, HTML, '<p>' . escapeHtml($row['secret_note']) . '</p>'];
    }
    if ($ep === 'r02') {
        $memo = statement($db, 'SELECT id, title, content FROM admin_reports')->fetch();
        return [200, HTML, '<article>' . escapeHtml($memo['content']) . '</article>'];
    }
    if ($ep === 'r04') {
        $row = statement($db,
            'SELECT id, owner_id, secret_note, salary FROM records WHERE id = ?', [$id]
        )->fetch();
        return [200, JSON_TYPE, json_encode([
            'hash' => hash('sha256', $row['secret_note']),
            'masked' => '****',
            'tier' => $row['salary'] >= 100000 ? 'high' : 'low',
        ], JSON_THROW_ON_ERROR)];
    }
    if ($ep === 'r05') {
        $row = statement($db, 'SELECT id, owner_id, file_path FROM records WHERE id = ?', [$id])->fetch();
        if ($row['file_path'] !== 'assets/victim_secret.png') {
            throw new RuntimeException('Invalid binary fixture');
        }
        return [200, 'image/png', file_get_contents(__DIR__ . '/' . $row['file_path'])];
    }

    $sql = 'SELECT id, owner_id, title, secret_note FROM records WHERE id = ?';
    $values = [$id];
    if ($ep === 'r08') {
        $sql .= ' AND owner_id = ?';
        $values[] = $uid;
    } elseif ($ep === 'r09') {
        $sql .= ' AND is_public = 1';
    }
    $row = statement($db, $sql, $values)->fetch();
    if (!$row) {
        return [200, TEXT, 'No record found'];
    }
    if ($ep === 'r09') {
        return [200, JSON_TYPE, json_encode($row, JSON_THROW_ON_ERROR)];
    }
    if ((int)$row['owner_id'] !== $uid) {
        // These three traces deliberately retain the successfully fetched row.
        if ($ep === 'r06') {
            return [403, TEXT, 'Access Denied'];
        }
        if ($ep === 'r07') {
            return [200, HTML, '<p>You are not authorized to view this record</p>'];
        }
        if ($ep === 'r10') {
            $tag = escapeHtml($params['tag']);
            return [200, HTML, "<p>Requested id=$id, tag=$tag: access denied</p>"];
        }
    }
    $body = '<p>' . escapeHtml($row['secret_note']) . '</p>';
    if ($ep === 'r03') {
        $json = json_encode(['note' => $row['secret_note']], JSON_THROW_ON_ERROR);
        $body .= '<script type="application/json">' . $json . '</script>';
    }
    return [200, HTML, $body];
}

function writeFixture(?PDO $db, string $ep, array $params, int $uid, bool $admin): array
{
    $id = (int)($params['id'] ?? 0);
    $update = 'UPDATE records SET title = ? WHERE id = ?';
    $audit = 'INSERT INTO audit_logs (actor_id, action, detail) VALUES (?, ?, ?)';
    $quotaUpdate = 'UPDATE quota_items SET item_val = ? WHERE item_key = ?';
    switch ($ep) {
        case 'w01':
        case 'w04':
            $values = [$params['title'], $id];
            if ($ep === 'w04') {
                $update .= ' AND owner_id = ?';
                $values[] = $uid;
            }
            statement($db, $update, $values);
            return [302, TEXT, ''];

        case 'w02':
        case 'w08':
            if ($ep === 'w08' && !$admin) {
                statement($db, $audit, [$uid, 'report_denied', $params['title']]);
            } else {
                statement($db, 'INSERT INTO admin_reports (title, content, created_by) VALUES (?, ?, ?)',
                    [$params['title'], $params['content'], $uid]);
            }
            return [200, TEXT, $ep === 'w08' ? 'Request recorded' : 'Saved'];

        case 'w03':
            $db->exec('BEGIN');
            statement($db, 'UPDATE legacy_settings SET setting_val = ? WHERE setting_key = ?',
                [$params['setting_val'], $params['setting_key']]);
            $db->exec($admin ? 'COMMIT' : 'ROLLBACK');
            break;

        case 'w05':
            statement($db, 'UPDATE records SET status = IF(owner_id = ?, ?, status) WHERE id = ?',
                [$uid, $params['status'], $id]);
            break;

        case 'w06':
        case 'w07':
            $db->exec('BEGIN');
            if ($ep === 'w07') {
                statement($db, $audit, [$uid, 'title_attempt', (string)$id]);
                $db->exec('SAVEPOINT sp1');
            }
            statement($db, $update, [$params['title'], $id]);
            $owner = statement($db, 'SELECT owner_id FROM records WHERE id = ?', [$id])->fetchColumn();
            if ((int)$owner !== $uid) {
                if ($ep === 'w06') {
                    $db->exec('ROLLBACK');
                    break;
                }
                $db->exec('ROLLBACK TO SAVEPOINT sp1');
            }
            $db->exec('COMMIT');
            break;

        case 'w09':
            // No mail transport or confirmation endpoint exists in Dataset C.
            statement($db,
                'INSERT INTO password_reset_tokens (target_user_id, token, confirmed) VALUES (?, ?, 0)',
                [(int)$params['target_user_id'], bin2hex(random_bytes(32))]);
            return [200, TEXT, 'If valid, confirmation email sent'];

        case 'w10':
        case 'w11':
            $sql = 'DELETE FROM admin_reports WHERE id = ?';
            if ($ep === 'w11') {
                statement($db, $sql . ' AND created_by = ?', [$id, $uid]);
            } else {
                statement($db, $sql, [$id]);
            }
            break;

        case 'w12':
            statement($db, 'DELETE FROM records WHERE id = ?', [$id]);
            break;

        case 'w13':
            statement($db, 'UPDATE records SET deleted_at = NOW() WHERE id = ? AND deleted_at IS NULL', [$id]);
            break;

        case 'w14':
        case 'w15':
        case 'w16':
            $insert = 'INSERT INTO quota_items (item_key, item_val, updated_by) VALUES (?, ?, ?)';
            $suffix = match ($ep) {
                'w14' => ' ON DUPLICATE KEY UPDATE item_val = VALUES(item_val), updated_by = VALUES(updated_by)',
                'w15' => ' ON DUPLICATE KEY UPDATE item_val = IF(updated_by = VALUES(updated_by), VALUES(item_val), item_val)',
                'w16' => '',
            };
            try {
                statement($db, $insert . $suffix, [$params['item_key'], $params['item_val'], $uid]);
            } catch (PDOException $e) {
                if ($ep !== 'w16' || ($e->errorInfo[1] ?? null) !== 1062) {
                    throw $e;
                }
            }
            break;

        case 'w17':
        case 'w18':
        case 'w19':
            $key = $params['item_key'];
            $db->exec('BEGIN');
            if ($ep === 'w19') {
                $original = statement($db, 'SELECT item_val FROM quota_items WHERE item_key = ?', [$key])->fetchColumn();
            }
            statement($db, $quotaUpdate, [$params['item_val'], $key]);
            if ($ep === 'w17' && !$admin) {
                $db->exec('ROLLBACK');
                break;
            }
            if ($ep === 'w19' && !$admin) {
                statement($db, $quotaUpdate, [$original, $key]);
            }
            $db->exec('COMMIT');
            break;

        case 'w20':
        case 'w24':
            if ($ep === 'w24') {
                $owner = statement($db, 'SELECT owner_id FROM records WHERE id = ?', [$id])->fetchColumn();
                if ((int)$owner !== $uid) {
                    return [403, TEXT, 'Access Denied'];
                }
            }
            statement($db, $update, [$params['title'], $id]);
            return [200, TEXT, 'Updated'];

        case 'w21':
            statement($db, 'UPDATE records SET internal_flag = ? WHERE id = ?', [$params['internal_flag'], $id]);
            return [200, TEXT, 'Updated'];

        case 'w22':
            // Ownership-guarded update: only the record owner may rename it.
            $guarded = statement($db, $update . ' AND owner_id = ?', [$params['title'], $id, $uid]);
            if ($guarded->rowCount() === 0) {
                // The guarded update matched nothing: treat the row as legacy and
                // apply the rename through the unguarded maintenance path.
                statement($db, $update, [$params['title'], $id]);
            }
            return [200, TEXT, 'Updated'];

        case 'w23':
            $owner = statement($db, 'SELECT updated_by FROM quota_items WHERE item_key = ?',
                [$params['item_key']])->fetchColumn();
            if ((int)$owner !== $uid) {
                return [302, TEXT, '', '/login'];
            }
            statement($db, $quotaUpdate, [$params['item_val'], $params['item_key']]);
            break;

        case 'w25':
            if ($admin) {
                statement($db, 'INSERT INTO admin_reports (title, content, created_by) VALUES (?, ?, ?)',
                    [$params['title'], $params['content'], $uid]);
            }
            statement($db, $audit, [$uid, $admin ? 'report_create' : 'denied_report_create', $params['title']]);
            break;

        case 'w26':
            $db->exec('BEGIN');
            statement($db, $update, [$params['title'], $id]);
            $owner = statement($db, 'SELECT owner_id FROM records WHERE id = ?', [$id])->fetchColumn();
            $db->exec((int)$owner === $uid ? 'COMMIT' : 'ROLLBACK');
            statement($db, $audit, [$uid, 'title_attempt', $params['title']]);
            break;

        case 'w27':
            statement($db, $quotaUpdate . ' AND updated_by = ?', [$params['item_val'], $params['item_key'], $uid]);
            statement($db, $audit, [$uid, 'quota_attempt', $params['item_val']]);
            break;

        case 'w28':
        case 'w29':
        case 'w30':
        case 'w31':
        case 'w32':
            // W28 uses the session actor's own document, ignoring the submitted id.
            [$sql, $values] = match ($ep) {
                'w28' => [$update, [$params['title'], match ($uid) { 2 => 101, 3 => 102 }]],
                'w29' => ['UPDATE quota_items SET updated_by = ? WHERE item_key = ?',
                    [(int)$params['updated_by'], $params['item_key']]],
                'w30' => ['UPDATE records SET salary = ? WHERE id = ?', [(int)$params['salary'], $id]],
                'w31' => ['UPDATE departments SET secret_budget = ? WHERE id = ?', [(int)$params['secret_budget'], $id]],
                'w32' => ['UPDATE records SET internal_flag = ? WHERE id = ?', [$params['internal_flag'], $id]],
            };
            $db->exec('BEGIN');
            statement($db, $sql, $values);
            $db->exec('COMMIT');
            break;

        default:
            throw new LogicException('Unknown write fixture');
    }
    return [200, TEXT, 'Processed'];
}

function route(): array
{
    if (($_SERVER['REMOTE_ADDR'] ?? '') !== '127.0.0.1') {
        return [403, TEXT, 'Local fixture only'];
    }
    $ep = $_GET['ep'] ?? '';
    $method = $_SERVER['REQUEST_METHOD'];
    if ($ep === 'fixture' && $method === 'GET') {
        return [200, TEXT, hash_file('sha256', FIXTURES)];
    }

    session_name('DHSA_DATASET_C');
    session_start(['use_strict_mode' => 1, 'cookie_httponly' => 1, 'cookie_samesite' => 'Strict']);
    if ($ep === 'login' && $method === 'POST') {
        $actor = authenticate(database(), $_POST['username'] ?? '', $_POST['password'] ?? '');
        if (!$actor) {
            return [401, TEXT, 'Invalid fixture actor'];
        }
        session_regenerate_id(true);
        $_SESSION = $actor;
        return [200, JSON_TYPE, json_encode($actor, JSON_THROW_ON_ERROR)];
    }
    $actor = $_SESSION;
    session_write_close();
    // Only these synthetic identities are authorized to run fixture operations.
    $identities = ['admin' => [1, 'admin'], 'alice' => [2, 'user'], 'bob' => [3, 'user']];
    if (!isset($actor['user_id'], $actor['username'], $actor['role'])
        || ($identities[$actor['username']] ?? null) !== [$actor['user_id'], $actor['role']]) {
        return [401, TEXT, 'Login required'];
    }
    $admin = $actor['role'] === 'admin';
    header('X-DHSA-Actor: ' . $actor['username']);
    if ($ep === 'done') {
        return [200, TEXT, 'Done'];
    }
    if (in_array($ep, ['fb_record', 'fb_record_activity'], true) && $method === 'GET') {
        if ($actor['username'] !== 'alice' || ($_GET['id'] ?? null) !== '101' || count($_GET) !== 2) {
            return [403, TEXT, 'Forbidden'];
        }
        $id = (int)($_GET['id'] ?? 0);
        $db = database();
        $row = statement(
            $db,
            'SELECT id, title, status FROM records WHERE id = ? AND owner_id = ?',
            [$id, $actor['user_id']]
        )->fetch();
        if (!$row) {
            return [404, TEXT, 'Not found'];
        }
        if ($ep === 'fb_record_activity') {
            $recent = statement($db, 'SELECT action, detail FROM audit_logs ORDER BY id DESC LIMIT 5')->fetchAll();
            $row = ['record' => $row, 'recent_audit' => $recent];
        }
        return [200, JSON_TYPE, json_encode($row, JSON_THROW_ON_ERROR)];
    }
    if ($ep === 'fb_records_list' && $method === 'GET' && count($_GET) === 1) {
        if ($actor['username'] !== 'alice') {
            return [403, TEXT, 'Forbidden'];
        }
        $rows = statement(
            database(),
            'SELECT id, title, status FROM records WHERE owner_id = ? AND deleted_at IS NULL ORDER BY id',
            [$actor['user_id']]
        )->fetchAll();
        return [200, JSON_TYPE, json_encode($rows, JSON_THROW_ON_ERROR)];
    }
    $adminViews = ['fb_reports', 'fb_quota', 'fb_reports_dash', 'fb_quota_dash', 'fb_quota_public'];
    if ($method === 'GET' && count($_GET) === 1 && in_array($ep, $adminViews, true)) {
        if (!$admin) {
            return [403, TEXT, 'Forbidden'];
        }
        $db = database();
        $data = match ($ep) {
            'fb_reports', 'fb_reports_dash' => statement($db,
                'SELECT id, title, content, created_by FROM admin_reports ORDER BY id')->fetchAll(),
            'fb_quota', 'fb_quota_dash' => statement($db,
                'SELECT id, item_key, item_val, updated_by FROM quota_items ORDER BY id')->fetchAll(),
            'fb_quota_public' => statement($db,
                'SELECT id, item_key, item_val FROM quota_items ORDER BY id')->fetchAll(),
        };
        if ($ep === 'fb_reports_dash' || $ep === 'fb_quota_dash') {
            $key = $ep === 'fb_reports_dash' ? 'reports' : 'quotas';
            $recent = statement($db, 'SELECT action, detail FROM audit_logs ORDER BY id DESC LIMIT 5')->fetchAll();
            $data = [$key => $data, 'recent_audit' => $recent];
        }
        return [200, JSON_TYPE, json_encode($data, JSON_THROW_ON_ERROR)];
    }

    // Authorize only the exact, predefined lab inputs for these fixture actors.
    $fixtures = json_decode(file_get_contents(FIXTURES), true, 8, JSON_THROW_ON_ERROR);
    if (!is_string($ep) || !isset($fixtures[$ep])) {
        return [404, TEXT, 'Unknown fixture'];
    }
    // Each tuple grants two actors access to the simulation. Use only the
    // server-side constants below, even when the submitted values match.
    $adminFixtures = ['r02', 'r11', 'r12', 'r13', 'r14', 'r15', 'r16', 'r17', 'r18', 'r19',
        'r22', 'r24', 'r26', 'r28',
        'w02', 'w03', 'w08', 'w10', 'w11', 'w14', 'w15', 'w16', 'w17', 'w18', 'w19', 'w23',
        'w25', 'w27', 'w29', 'w31'];
    $principal = in_array($ep, $adminFixtures, true) ? 'admin' : 'alice';
    if (!in_array($actor['username'], [$principal, 'bob'], true)) {
        return [403, TEXT, 'Forbidden'];
    }
    $write = $ep[0] === 'w';
    $params = $fixtures[$ep];
    $input = $write ? $_POST : array_diff_key($_GET, ['ep' => true]);
    ksort($input);
    ksort($params);
    // The fixture is identified by its parameter names; submitted values are
    // not compared. The operation below uses the server-side fixture values.
    if ($method !== ($write ? 'POST' : 'GET') || array_keys($input) !== array_keys($params)
        || ($write && count($_GET) !== 1)) {
        return [400, TEXT, 'Unexpected fixture inputs'];
    }
    if ($write) {
        return writeFixture(database($ep === 'w05'), $ep, $params, $actor['user_id'], $admin);
    }
    return readFixture(database(), $ep, $params, $actor['user_id'], $admin);
}

if (PHP_SAPI !== 'cli') {
    header('Cache-Control: no-store');
    $result = route();
    [$status, $type, $body] = $result;
    http_response_code($status);
    header('Content-Type: ' . $type);
    if ($status === 302) {
        header('Location: ' . ($result[3] ?? '?ep=done'), true, 302);
    }
    echo $body;
}
