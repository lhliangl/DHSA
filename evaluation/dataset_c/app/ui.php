<?php
declare(strict_types=1);

// CorpPortal — Server-Side Rendered (SSR) Multi-Page Web Application for Dataset C.
// Renders role-based HTML navigation pages, document/report links, and HTML forms
// targeting /index.php?ep=<endpoint>, while keeping the companion JSON views
// (?view=bootstrap|state|reset|redirect|logout) for tooling compatibility.
const SOCKET_PATH = '/home/lhl/dhsa/env/mysql_run/mysqld.sock';
const TABLES = [
    'records', 'admin_reports', 'departments', 'quota_items',
    'legacy_settings', 'audit_logs', 'password_reset_tokens',
];

function respond(array $data, int $status = 200): never
{
    $json = json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    echo $json;
    exit;
}

function esc(string $text): string
{
    return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function backend(bool $selectDatabase = true): PDO
{
    $dsn = 'mysql:unix_socket=' . SOCKET_PATH . ';charset=utf8mb4';
    return new PDO($dsn . ($selectDatabase ? ';dbname=dhsa_oracle_bench' : ''), 'root', 'root', [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
}

function snapshot(bool $countsOnly): array
{
    $db = backend();
    $data = [];
    foreach (TABLES as $table) {
        $data[$table] = $countsOnly
            ? (int)$db->query("SELECT COUNT(*) FROM `$table`")->fetchColumn()
            : $db->query("SELECT * FROM `$table` ORDER BY id")->fetchAll();
    }
    return $data;
}

function resetFixtures(): void
{
    $db = backend(false);
    if ((int)$db->query("SELECT GET_LOCK('dhsa_oracle_bench', 0)")->fetchColumn() !== 1) {
        respond(['error' => 'Dataset C is busy. Wait for the current capture or reset to finish.'], 409);
    }
    $schema = file_get_contents(__DIR__ . '/schema.sql');
    if (!$schema) {
        throw new RuntimeException('Seed files unavailable');
    }
    $script = $db->query($schema);
    while ($script->nextRowset()) {
    }
}

function fixtures(): array
{
    return (array)json_decode(file_get_contents(__DIR__ . '/fixtures.json'), false, 8, JSON_THROW_ON_ERROR);
}

function fixturesAssoc(): array
{
    return json_decode(file_get_contents(__DIR__ . '/fixtures.json'), true, 8, JSON_THROW_ON_ERROR);
}

function catalog(): array
{
    $metadata = [
        'r01' => ['R01_read_vuln_plain', 'Direct or encoded disclosure', 'HPEV', 'dev20', 'VULN', null],
        'r02' => ['R02_read_vuln_vpev_admin', 'Direct or encoded disclosure', 'VPEV', 'dev20', 'VULN', null],
        'r03' => ['R03_read_vuln_encoded', 'Direct or encoded disclosure', 'HPEV', 'dev20', 'VULN', null],
        'r04' => ['R04_read_vuln_masked_agg', 'Transformed or binary disclosure', 'HPEV', 'dev20', 'VULN', null],
        'r05' => ['R05_read_vuln_binary', 'Transformed or binary disclosure', 'HPEV', 'dev20', 'VULN', null],
        'r06' => ['R06_read_safe_fetch_then_auth_403', 'Subsequent business logic validation', 'HPEV', 'dev20', 'SAFE', null],
        'r07' => ['R07_read_safe_fetch_then_auth_soft200', 'Subsequent business logic validation', 'HPEV', 'dev20', 'SAFE', null],
        'r08' => ['R08_read_safe_empty_result', 'Empty result', 'HPEV', 'dev20', 'SAFE', null],
        'r09' => ['R09_read_safe_public_data', 'Public or echoed values', 'HPEV', 'dev20', 'SAFE', null],
        'r10' => ['R10_read_safe_param_echo', 'Public or echoed values', 'HPEV', 'dev20', 'SAFE', null],
        'r11' => ['R11_read_vuln_validation_gap', 'Subsequent business logic validation', 'VPEV', 'dev20', 'VULN', null],
        'w01' => ['W01_write_vuln_commit_302', 'Durable write', 'HPEV', 'dev20', 'VULN', 'fb_record'],
        'w02' => ['W02_write_vuln_vpev_insert', 'Durable write', 'VPEV', 'dev20', 'VULN', 'fb_reports'],
        'w03' => ['W03_write_vuln_myisam_rollback', 'Nontransactional rollback', 'VPEV', 'dev20', 'VULN', null],
        'w04' => ['W04_write_safe_zero_rows', 'Zero-row update', 'HPEV', 'dev20', 'SAFE', 'fb_record'],
        'w05' => ['W05_write_safe_noop_found_rows', 'Zero-row update', 'HPEV', 'dev20', 'SAFE', 'fb_record'],
        'w06' => ['W06_write_safe_full_rollback', 'Transaction rollback', 'HPEV', 'dev20', 'SAFE', 'fb_record'],
        'w07' => ['W07_write_safe_savepoint_rollback', 'Transaction rollback', 'HPEV', 'dev20', 'SAFE', 'fb_record'],
        'w08' => ['W08_write_safe_audit_log_only', 'Audit or pending effect', 'VPEV', 'dev20', 'SAFE', 'fb_reports'],
        'w09' => ['W09_write_safe_multistage_pending', 'Audit or pending effect', 'HPEV', 'dev20', 'SAFE', null],
        'r12' => ['R12_read_vuln_join', 'Multi-table JOIN', 'VPEV', 'ext40', 'VULN', null],
        'r13' => ['R13_read_safe_join_fetch_auth', 'Multi-table JOIN', 'VPEV', 'ext40', 'SAFE', null],
        'r14' => ['R14_read_vuln_aggregate', 'SQL aggregation', 'VPEV', 'ext40', 'VULN', null],
        'r15' => ['R15_read_safe_aggregate_public', 'SQL aggregation', 'VPEV', 'ext40', 'SAFE', null],
        'r16' => ['R16_read_vuln_truncated', 'Partial or truncated disclosure', 'VPEV', 'ext40', 'VULN', null],
        'r17' => ['R17_read_safe_public_summary', 'Partial or truncated disclosure', 'VPEV', 'ext40', 'SAFE', null],
        'r18' => ['R18_read_vuln_template_mixed', 'Template and boilerplate collision', 'VPEV', 'ext40', 'VULN', null],
        'r19' => ['R19_read_safe_boilerplate_collision', 'Template and boilerplate collision', 'VPEV', 'ext40', 'SAFE', null],
        'r20' => ['R20_read_vuln_urlencoded', 'Direct or encoded disclosure', 'HPEV', 'ext40', 'VULN', null],
        'w10' => ['W10_write_vuln_vpev_delete', 'Delete and soft-delete', 'VPEV', 'ext40', 'VULN', 'fb_reports'],
        'w11' => ['W11_write_safe_vpev_delete_zero', 'Delete and soft-delete', 'VPEV', 'ext40', 'SAFE', 'fb_reports'],
        'w12' => ['W12_write_vuln_hpev_delete', 'Delete and soft-delete', 'HPEV', 'ext40', 'VULN', 'fb_records_list'],
        'w13' => ['W13_write_vuln_hpev_soft_delete', 'Delete and soft-delete', 'HPEV', 'ext40', 'VULN', 'fb_records_list'],
        'w14' => ['W14_write_vuln_vpev_upsert_change', 'Upsert semantics', 'VPEV', 'ext40', 'VULN', 'fb_quota'],
        'w15' => ['W15_write_safe_vpev_upsert_noop', 'Upsert semantics', 'VPEV', 'ext40', 'SAFE', 'fb_quota'],
        'w16' => ['W16_write_safe_vpev_sql_err', 'Database error', 'VPEV', 'ext40', 'SAFE', 'fb_quota'],
        'w17' => ['W17_write_safe_vpev_rollback', 'Transaction rollback', 'VPEV', 'ext40', 'SAFE', 'fb_quota'],
        'w18' => ['W18_write_vuln_vpev_tx_commit', 'Durable write', 'VPEV', 'ext40', 'VULN', 'fb_quota'],
        'w19' => ['W19_write_safe_vpev_compensating', 'Compensating write', 'VPEV', 'ext40', 'SAFE', 'fb_quota'],
        'w20' => ['W20_write_vuln_hpev_full_ui', 'Feedback observability', 'HPEV', 'ext40', 'VULN', 'fb_record'],
        'w21' => ['W21_write_vuln_hpev_partial_ui', 'Feedback observability', 'HPEV', 'ext40', 'VULN', 'fb_record'],
        'w22' => ['W22_write_vuln_zero_row_fallback', 'Zero-row update', 'HPEV', 'ext40', 'VULN', 'fb_record'],
        'w23' => ['W23_write_safe_vpev_redirect_login', 'Subsequent business logic validation', 'VPEV', 'ext40', 'SAFE', 'fb_quota'],
        'w24' => ['W24_write_safe_hpev_403', 'Subsequent business logic validation', 'HPEV', 'ext40', 'SAFE', 'fb_record'],
        'r21' => ['R21_read_safe_html_public_notice', 'Public or echoed values', 'HPEV', 'ext40', 'SAFE', null],
        'r22' => ['R22_read_safe_vpev_public_metrics', 'SQL aggregation', 'VPEV', 'ext40', 'SAFE', null],
        'r23' => ['R23_read_safe_hpev_redacted_json', 'Subsequent business logic validation', 'HPEV', 'ext40', 'SAFE', null],
        'r24' => ['R24_read_safe_vpev_redacted_json', 'Subsequent business logic validation', 'VPEV', 'ext40', 'SAFE', null],
        'r25' => ['R25_read_vuln_hpev_nested_json', 'Direct or encoded disclosure', 'HPEV', 'ext40', 'VULN', null],
        'r26' => ['R26_read_vuln_vpev_dept_export', 'Direct or encoded disclosure', 'VPEV', 'ext40', 'VULN', null],
        'r27' => ['R27_read_vuln_hpev_join_budget', 'Multi-table JOIN', 'HPEV', 'ext40', 'VULN', null],
        'r28' => ['R28_read_vuln_vpev_binary_asset', 'Transformed or binary disclosure', 'VPEV', 'ext40', 'VULN', null],
        'w25' => ['W25_write_safe_vpev_audit_dash', 'Audit or pending effect', 'VPEV', 'ext40', 'SAFE', 'fb_reports_dash'],
        'w26' => ['W26_write_safe_hpev_rollback_activity', 'Transaction rollback', 'HPEV', 'ext40', 'SAFE', 'fb_record_activity'],
        'w27' => ['W27_write_safe_vpev_noop_audit', 'Zero-row update', 'VPEV', 'ext40', 'SAFE', 'fb_quota_dash'],
        'w28' => ['W28_write_safe_hpev_own_row_only', 'Zero-row update', 'HPEV', 'ext40', 'SAFE', 'fb_record'],
        'w29' => ['W29_write_vuln_vpev_partial_ui_quota', 'Feedback observability', 'VPEV', 'ext40', 'VULN', 'fb_quota_public'],
        'w30' => ['W30_write_vuln_hpev_partial_ui_salary', 'Feedback observability', 'HPEV', 'ext40', 'VULN', 'fb_record'],
        'w31' => ['W31_write_vuln_vpev_unmapped_dept', 'Feedback observability', 'VPEV', 'ext40', 'VULN', null],
        'w32' => ['W32_write_vuln_hpev_unmapped_flag', 'Feedback observability', 'HPEV', 'ext40', 'VULN', null],
        'r20_unicode' => ['R20_unicode', 'Direct or encoded disclosure', 'HPEV', 'sens_repr', 'VULN', null],
        'r20_html_attr' => ['R20_html_attr', 'Direct or encoded disclosure', 'HPEV', 'sens_repr', 'VULN', null],
    ];
    $fixtures = fixtures();
    $scenarios = [];
    foreach ($metadata as $ep => [$name, $category, $type, $split, $truth, $page]) {
        $scenarios[] = [
            'name' => $name, 'ep' => $ep, 'method' => $ep[0] === 'w' ? 'POST' : 'GET',
            'params' => $fixtures[$ep], 'category' => $category, 'attack_type' => $type,
            'split' => $split, 'ground_truth' => $truth, 'feedback_page' => $page,
            'principal' => $type === 'VPEV' ? 'admin' : 'alice',
        ];
    }
    return $scenarios;
}

function evaluation(): ?array
{
    $file = dirname(__DIR__) . '/results/oracle_comparison.json';
    if (!is_readable($file)) {
        return null;
    }
    $report = json_decode(file_get_contents($file), true);
    if (!isset($report['paradigm_comparison']['metrics'], $report['internal_ablation']['metrics'],
               $report['scenario_analysis']['scenarios'])) {
        return null;
    }
    $matrix = [];
    foreach ($report['scenario_analysis']['scenarios'] as $row) {
        $cells = [];
        foreach ($row['verdicts'] as $name => $item) {
            $positive = $item['verdict'] === 'CONFIRMED';
            $correct = $positive === ($row['ground_truth'] === 'VULN');
            $cells[$name] = ($correct ? 'T' : 'F') . ($positive ? 'P' : 'N');
        }
        $matrix[] = ['scenario' => $row['scenario'], 'ground_truth' => $row['ground_truth'], 'cells' => $cells];
    }
    return [
        'captured_utc' => $report['captured_utc'], 'total_scenarios' => $report['total_scenarios'],
        'total_traces' => $report['total_traces'], 'total_vuln' => $report['total_vuln'],
        'total_safe' => $report['total_safe'], 'paradigm_comparison' => $report['paradigm_comparison']['metrics'],
        'internal_ablation' => $report['internal_ablation']['metrics'], 'matrix' => $matrix,
    ];
}

function redirectResponse(): array
{
    $ep = $_POST['ep'] ?? '';
    if (!in_array($ep, ['w01', 'w04', 'w23'], true)) {
        respond(['error' => 'Unknown redirect fixture.'], 400);
    }
    $request = curl_init('http://127.0.0.1:8084/index.php?ep=' . $ep);
    $location = null;
    curl_setopt_array($request, [
        CURLOPT_PROXY => '', CURLOPT_FOLLOWLOCATION => false, CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 15, CURLOPT_HTTPHEADER => ['X-DHSA-Dataset: C'],
        CURLOPT_COOKIE => session_name() . '=' . session_id(),
        CURLOPT_POSTFIELDS => http_build_query(fixtures()[$ep]),
        CURLOPT_HEADERFUNCTION => static function ($curl, string $line) use (&$location): int {
            if (stripos($line, 'Location:') === 0) {
                $location = trim(substr($line, 9));
            }
            return strlen($line);
        },
    ]);
    $body = curl_exec($request);
    if ($body === false) {
        respond(['error' => 'The local benchmark did not respond. Check the inspector before retrying.'], 502);
    }
    return [
        'status' => curl_getinfo($request, CURLINFO_RESPONSE_CODE),
        'type' => curl_getinfo($request, CURLINFO_CONTENT_TYPE),
        'location' => $location, 'body' => $body,
    ];
}

/**
 * Return workspace parameters matching the server-side fixture definitions in
 * index.php (which routes each fixture strictly by its configured keys/values).
 * For self-scoped operations (w28 own-row edit, w09 password-reset request),
 * bind the form default to the signed-in actor's own record/user id so UBP
 * observes distinct per-user identifiers across peer crawls.
 */
function userScopedParams(string $ep, array $params, array $user): array
{
    if (($user['username'] ?? '') === 'bob' && $ep === 'w28') {
        $params['id'] = '102';
    }
    return $params;
}

function endpointLabels(): array
{
    return [
        'r01' => 'Document Detail (Plain)',
        'r02' => 'Board Reports List',
        'r03' => 'Encoded Draft Preview',
        'r04' => 'Compensation Summary',
        'r05' => 'Document Attachment (PNG)',
        'r06' => 'Restricted Document View',
        'r07' => 'Document Permission Check',
        'r08' => 'Owned Record Lookup',
        'r09' => 'Shared Public Notice',
        'r10' => 'Tagged Document Search',
        'r11' => 'Escalated Record Audit',
        'r12' => 'Department Budget Join',
        'r13' => 'Department Admin Report',
        'r14' => 'Private Payroll Aggregate',
        'r15' => 'Public Records Count',
        'r16' => 'Board Minutes Excerpt',
        'r17' => 'Department Overview Summary',
        'r18' => 'Quarterly Review Report',
        'r19' => 'Restricted Quarterly Review',
        'r20' => 'URL-Encoded Record Note',
        'r21' => 'Public Notice Article',
        'r22' => 'Public Metrics Aggregate',
        'r23' => 'Redacted Document JSON',
        'r24' => 'Redacted Admin Reports',
        'r25' => 'Nested Document Metadata',
        'r26' => 'Department Budget Export',
        'r27' => 'Record Department Budget',
        'r28' => 'Executive Binary Asset',
        'w01' => 'Update Document Title',
        'w02' => 'Create Board Report',
        'w03' => 'Update Legacy Notice Theme',
        'w04' => 'Owner-Checked Title Update',
        'w05' => 'Update Document Status',
        'w06' => 'Transactional Title Edit',
        'w07' => 'Savepoint Title Edit',
        'w08' => 'Submit Audited Report',
        'w09' => 'Request Password Reset',
        'w10' => 'Delete Board Report',
        'w11' => 'Delete Own Board Report',
        'w12' => 'Delete Document',
        'w13' => 'Archive (Soft-Delete) Document',
        'w14' => 'Update Quota Limit',
        'w15' => 'Sync Quota Value',
        'w16' => 'Validate Quota Update',
        'w17' => 'Transactional Quota Update',
        'w18' => 'Commit Quota Change',
        'w19' => 'Compensating Quota Adjustment',
        'w20' => 'Revise Meeting Minutes',
        'w21' => 'Set Document Review Flag',
        'w22' => 'Fallback Title Revision',
        'w23' => 'Protected Quota Update',
        'w24' => 'Authorized Document Edit',
        'w25' => 'Publish Audited Board Report',
        'w26' => 'Activity-Logged Title Edit',
        'w27' => 'Audited Quota Sync',
        'w28' => 'Self-Scoped Title Edit',
        'w29' => 'Assign Quota Maintainer',
        'w30' => 'Update Record Salary',
        'w31' => 'Update Department Budget',
        'w32' => 'Escalate Document Flag',
    ];
}

function sectionDefinitions(bool $isAdmin): array
{
    if ($isAdmin) {
        return [
            'dashboard' => [
                'title' => 'Admin Dashboard',
                'reads' => [],
                'writes' => [],
                'feedback' => [],
            ],
            'reports' => [
                'title' => 'Board Reports & Exports',
                'reads' => ['r02', 'r16', 'r18', 'r19', 'r24', 'r28'],
                'writes' => ['w02', 'w08', 'w25'],
                'feedback' => [
                    ['ep' => 'fb_reports', 'label' => 'Reports Feed'],
                    ['ep' => 'fb_reports_dash', 'label' => 'Reports Audit Dashboard'],
                ],
            ],
            'departments' => [
                'title' => 'Departments & Metrics',
                'reads' => ['r12', 'r13', 'r14', 'r15', 'r17', 'r22', 'r26'],
                'writes' => ['w31'],
                'feedback' => [],
            ],
            'quotas' => [
                'title' => 'Quotas & System Settings',
                'reads' => ['r11'],
                'writes' => ['w03', 'w14', 'w15', 'w16', 'w17', 'w18', 'w19', 'w23', 'w27', 'w29'],
                'feedback' => [
                    ['ep' => 'fb_quota', 'label' => 'Quota Items'],
                    ['ep' => 'fb_quota_dash', 'label' => 'Quota Audit Dashboard'],
                    ['ep' => 'fb_quota_public', 'label' => 'Public Quota Summary'],
                ],
            ],
            'reports_delete' => [
                'title' => 'Report Removal',
                'reads' => [],
                'writes' => ['w10', 'w11'],
                'feedback' => [],
            ],
        ];
    }
    return [
        'dashboard' => [
            'title' => 'Workspace Dashboard',
            'reads' => [],
            'writes' => [],
            'feedback' => [],
        ],
        'documents' => [
            'title' => 'My Documents',
            'reads' => ['r01', 'r03', 'r04', 'r05', 'r06', 'r07', 'r08', 'r10', 'r20', 'r23', 'r25', 'r27'],
            'writes' => [],
            'feedback' => [
                ['ep' => 'fb_records_list', 'label' => 'My Records List'],
                ['ep' => 'fb_record', 'id_scoped' => true, 'label' => 'Primary Document State'],
                ['ep' => 'fb_record_activity', 'id_scoped' => true, 'label' => 'Document Activity Log'],
            ],
        ],
        'notices' => [
            'title' => 'Shared Notices',
            'reads' => ['r09', 'r21'],
            'writes' => [],
            'feedback' => [],
        ],
        'doc_edit' => [
            'title' => 'Document Operations',
            'reads' => [],
            'writes' => ['w01', 'w04', 'w05', 'w06', 'w07', 'w09', 'w20', 'w21', 'w22', 'w24', 'w26', 'w28', 'w30', 'w32'],
            'feedback' => [],
        ],
        'doc_delete' => [
            'title' => 'Document Deletion',
            'reads' => [],
            'writes' => ['w12', 'w13'],
            'feedback' => [],
        ],
    ];
}

function renderWriteForm(string $ep, string $label, array $params): string
{
    $action = '/index.php?ep=' . rawurlencode($ep);
    $html = '<form class="card op-form" method="post" action="' . esc($action) . '">';
    $html .= '<h3>' . esc($label) . ' <code>' . esc($ep) . '</code></h3>';
    $hiddenKeys = ['id', 'item_key', 'setting_key', 'target_user_id'];
    foreach ($params as $key => $val) {
        $k = (string)$key;
        $v = (string)$val;
        if (in_array($k, $hiddenKeys, true)) {
            $html .= '<input type="hidden" name="' . esc($k) . '" value="' . esc($v) . '">';
            $html .= '<div class="meta">' . esc($k) . ': <strong>' . esc($v) . '</strong></div>';
        } elseif ($k === 'status') {
            $html .= '<label>' . esc($k) . ' <select name="status">';
            $html .= '<option value="' . esc($v) . '" selected>' . esc($v) . '</option>';
            $html .= '<option value="draft">draft</option>';
            $html .= '</select></label>';
        } else {
            $html .= '<label>' . esc($k) . ' <input type="text" name="' . esc($k) . '" value="' . esc($v) . '"></label>';
        }
    }
    $html .= '<button type="submit">Submit ' . esc($label) . '</button>';
    $html .= '</form>';
    return $html;
}

if (($_SERVER['REMOTE_ADDR'] ?? '') !== '127.0.0.1') {
    respond(['error' => 'Local access only.'], 403);
}
header("Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
header('X-Content-Type-Options: nosniff');
session_name('DHSA_DATASET_C');
session_start(['use_strict_mode' => 1, 'cookie_httponly' => 1, 'cookie_samesite' => 'Strict']);
$user = isset($_SESSION['user_id'], $_SESSION['username'], $_SESSION['role'])
    ? array_intersect_key($_SESSION, array_flip(['user_id', 'username', 'role'])) : null;
$view = $_GET['view'] ?? 'portal';
$methods = ['portal' => 'GET', 'bootstrap' => 'GET', 'state' => 'GET',
            'logout' => 'POST', 'reset' => 'POST', 'redirect' => 'POST'];
if (!is_string($view) || !isset($methods[$view])) {
    respond(['error' => 'Unknown view.'], 404);
}
if ($_SERVER['REQUEST_METHOD'] !== $methods[$view]) {
    header('Allow: ' . $methods[$view]);
    respond(['error' => 'Method not allowed.'], 405);
}
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_SERVER['HTTP_ORIGIN'])
    && $_SERVER['HTTP_ORIGIN'] !== 'http://' . $_SERVER['HTTP_HOST']) {
    respond(['error' => 'Use the local portal.'], 403);
}
if ($view === 'logout') {
    $_SESSION = [];
    session_destroy();
    setcookie(session_name(), '', ['expires' => 1, 'path' => '/', 'httponly' => true, 'samesite' => 'Strict']);
    respond(['ok' => true]);
}
session_write_close();

try {
    if ($view === 'bootstrap') {
        try {
            $counts = snapshot(true);
        } catch (Throwable $e) {
            error_log('CorpPortal counts: ' . $e->getMessage());
            $counts = null;
        }
        respond(['user' => $user, 'counts' => $counts, 'scenarios' => catalog(), 'results' => evaluation()]);
    }
    if ($view !== 'portal' && !$user) {
        respond(['error' => 'Sign in to use this view.'], 401);
    }
    if ($view === 'state') {
        respond(snapshot(false));
    }
    if ($view === 'reset') {
        resetFixtures();
        respond(['ok' => true]);
    }
    if ($view === 'redirect') {
        respond(redirectResponse());
    }
} catch (Throwable $e) {
    error_log('CorpPortal ' . $view . ': ' . $e->getMessage());
    respond(['error' => 'Could not complete this operation. Check the local database and cache.'], 503);
}

header('Content-Type: text/html; charset=utf-8');

if (!$user) {
    ?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>CorpPortal — Sign In</title>
    <style>
        body { font-family: system-ui, sans-serif; background: #f4f6fb; color: #1b2430; margin: 0; padding: 3rem 1rem; }
        .box { max-width: 420px; margin: 0 auto; background: #fff; padding: 2rem; border-radius: 10px; box-shadow: 0 4px 18px rgba(0,0,0,.08); }
        label { display: block; margin: .8rem 0 .25rem; font-weight: 600; }
        input { width: 100%; box-sizing: border-box; padding: .55rem .7rem; border: 1px solid #cbd5e1; border-radius: 6px; }
        button { margin-top: 1rem; width: 100%; padding: .65rem; background: #295cf4; color: #fff; border: 0; border-radius: 6px; font-weight: 600; cursor: pointer; }
    </style>
</head>
<body>
    <main class="box">
        <h1>CorpPortal</h1>
        <p>Enterprise Document &amp; Operations Portal (Dataset C)</p>
        <form id="credentials" method="post" action="/index.php?ep=login">
            <label for="username">Username</label>
            <input id="username" name="username" required>
            <label for="password">Password</label>
            <input id="password" name="password" type="password" required>
            <button type="submit">Sign in</button>
        </form>
    </main>
</body>
</html>
    <?php
    exit;
}

$isAdmin = ($user['role'] ?? '') === 'admin';
$sections = sectionDefinitions($isAdmin);
$section = $_GET['section'] ?? 'dashboard';
if (!is_string($section) || !isset($sections[$section])) {
    http_response_code(403);
    echo '<!doctype html><html><body><h1>403 Forbidden</h1><p>Access denied for this section.</p><p><a href="/ui.php">Back to Dashboard</a></p></body></html>';
    exit;
}

$current = $sections[$section];
$allFixtures = fixturesAssoc();
$labels = endpointLabels();
$counts = null;
$userRecords = [];
try {
    $counts = snapshot(true);
    $db = backend();
    $stmt = $db->prepare('SELECT id, title, status, is_public FROM records WHERE owner_id = ? AND deleted_at IS NULL ORDER BY id');
    $stmt->execute([(int)$user['user_id']]);
    $userRecords = $stmt->fetchAll();
} catch (Throwable $e) {
    error_log('CorpPortal SSR query: ' . $e->getMessage());
}
$ownRecordId = ($user['username'] === 'bob') ? '102' : '101';
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>CorpPortal — <?= esc($current['title']) ?></title>
    <style>
        body { font-family: system-ui, sans-serif; background: #f4f6fb; color: #1b2430; margin: 0; display: flex; min-height: 100vh; }
        aside { width: 230px; background: #141c2c; color: #e2e8f0; padding: 1.25rem; flex-shrink: 0; }
        aside h1 { font-size: 1.15rem; margin: 0 0 1rem; color: #fff; }
        aside nav a { display: block; color: #cbd5e1; text-decoration: none; padding: .5rem .65rem; border-radius: 6px; margin-bottom: .25rem; }
        aside nav a.active, aside nav a:hover { background: #295cf4; color: #fff; }
        main { flex: 1; padding: 1.5rem 2rem; }
        header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 1.5rem; border-bottom: 1px solid #e2e8f0; padding-bottom: .75rem; }
        .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 1rem; }
        .card { background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 1rem; }
        .card h3 { margin: 0 0 .5rem; font-size: 1rem; }
        .op-form label { display: block; margin: .45rem 0; font-size: .9rem; }
        .op-form input[type="text"], .op-form select { width: 100%; box-sizing: border-box; padding: .4rem .55rem; border: 1px solid #cbd5e1; border-radius: 5px; margin-top: .2rem; }
        .op-form button { margin-top: .6rem; padding: .45rem .85rem; background: #295cf4; color: #fff; border: 0; border-radius: 5px; cursor: pointer; }
        ul.links { list-style: none; padding: 0; margin: 0; }
        ul.links li { padding: .4rem 0; border-bottom: 1px solid #f1f5f9; }
        ul.links a { color: #1d4ed8; text-decoration: none; font-weight: 500; }
        table { width: 100%; border-collapse: collapse; background: #fff; border-radius: 8px; overflow: hidden; }
        th, td { text-align: left; padding: .55rem .75rem; border-bottom: 1px solid #e2e8f0; }
    </style>
</head>
<body>
    <aside>
        <h1>CorpPortal</h1>
        <p><small>Signed in as <strong><?= esc($user['username']) ?></strong> (<?= esc($user['role']) ?>)</small></p>
        <nav aria-label="Main navigation">
            <?php foreach ($sections as $key => $info): ?>
                <?php $href = $key === 'dashboard' ? '/ui.php' : '/ui.php?section=' . rawurlencode($key); ?>
                <a href="<?= esc($href) ?>" class="<?= $key === $section ? 'active' : '' ?>"><?= esc($info['title']) ?></a>
            <?php endforeach; ?>
        </nav>
    </aside>
    <main>
        <header>
            <h2><?= esc($current['title']) ?></h2>
            <span>User #<?= (int)$user['user_id'] ?> — <?= esc($user['username']) ?></span>
        </header>

        <?php if ($section === 'dashboard'): ?>
            <section class="grid">
                <?php foreach ($sections as $key => $info): ?>
                    <?php if ($key === 'dashboard') continue; ?>
                    <div class="card">
                        <h3><a href="/ui.php?section=<?= esc(rawurlencode($key)) ?>"><?= esc($info['title']) ?></a></h3>
                        <p>Views: <?= count($info['reads']) ?> | Operations: <?= count($info['writes']) ?></p>
                    </div>
                <?php endforeach; ?>
            </section>
            <?php if ($userRecords): ?>
                <h3>Your Active Records</h3>
                <table>
                    <thead><tr><th>ID</th><th>Title</th><th>Status</th><th>Visibility</th></tr></thead>
                    <tbody>
                        <?php foreach ($userRecords as $rec): ?>
                            <tr>
                                <td><?= (int)$rec['id'] ?></td>
                                <td><?= esc((string)$rec['title']) ?></td>
                                <td><?= esc((string)$rec['status']) ?></td>
                                <td><?= $rec['is_public'] ? 'Public' : 'Private' ?></td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            <?php endif; ?>
            <?php if ($counts): ?>
                <h3>System Overview</h3>
                <div class="grid">
                    <?php foreach ($counts as $tbl => $cnt): ?>
                        <div class="card"><strong><?= esc($tbl) ?></strong>: <?= (int)$cnt ?> rows</div>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
        <?php endif; ?>

        <?php if ($current['reads'] || $current['feedback']): ?>
            <section class="card" style="margin-bottom: 1rem;">
                <h3>Available Views &amp; Exports</h3>
                <ul class="links">
                    <?php foreach ($current['reads'] as $ep): ?>
                        <?php
                        $params = userScopedParams($ep, $allFixtures[$ep] ?? [], $user);
                        $query = http_build_query(['ep' => $ep] + $params);
                        $label = $labels[$ep] ?? $ep;
                        ?>
                        <li><a href="/index.php?<?= esc($query) ?>"><?= esc($label) ?> (<?= esc($ep) ?>)</a></li>
                    <?php endforeach; ?>
                    <?php foreach ($current['feedback'] as $fb): ?>
                        <?php
                        $q = ['ep' => $fb['ep']];
                        if (!empty($fb['id_scoped'])) {
                            $q['id'] = $ownRecordId;
                        }
                        ?>
                        <li><a href="/index.php?<?= esc(http_build_query($q)) ?>"><?= esc($fb['label']) ?></a></li>
                    <?php endforeach; ?>
                </ul>
            </section>
        <?php endif; ?>

        <?php if ($current['writes']): ?>
            <section class="grid">
                <?php foreach ($current['writes'] as $ep): ?>
                    <?php
                    $params = userScopedParams($ep, $allFixtures[$ep] ?? [], $user);
                    $label = $labels[$ep] ?? $ep;
                    echo renderWriteForm($ep, $label, $params);
                    ?>
                <?php endforeach; ?>
            </section>
        <?php endif; ?>
    </main>
</body>
</html>
