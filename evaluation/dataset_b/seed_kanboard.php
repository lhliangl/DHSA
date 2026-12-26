<?php
require '/home/lhl/dhsa/modern_apps/kanboard-1.2.29/app/common.php';

$db = $container['db'];
$db->execute('SET FOREIGN_KEY_CHECKS=0');
foreach ([
    'task_has_links', 'task_has_files', 'task_has_metadata', 'task_has_tags',
    'task_has_external_links', 'subtask_time_tracking', 'subtasks', 'comments',
    'transitions', 'tasks', 'project_activities', 'project_daily_stats',
    'project_daily_column_stats', 'project_has_categories', 'project_has_files',
    'project_has_groups', 'project_has_metadata', 'project_has_notification_types',
    'project_has_roles', 'project_has_users', 'project_role_has_restrictions',
    'column_has_move_restrictions', 'column_has_restrictions', 'columns',
    'swimlanes', 'actions', 'action_has_params', 'custom_filters', 'projects',
    'group_has_users', 'groups', 'sessions', 'remember_me', 'last_logins'
] as $table) {
    $db->execute("TRUNCATE TABLE `$table`");
}
$db->execute('DELETE FROM users WHERE id > 1');
$db->execute('ALTER TABLE users AUTO_INCREMENT = 2');
$db->execute('SET FOREIGN_KEY_CHECKS=1');

$userModel = $container['userModel'];
$projectModel = $container['projectModel'];
$projectUserRoleModel = $container['projectUserRoleModel'];
$columnModel = $container['columnModel'];
$categoryModel = $container['categoryModel'];
$swimlaneModel = $container['swimlaneModel'];
$taskCreationModel = $container['taskCreationModel'];
$groupModel = $container['groupModel'];

$aliceId = $userModel->create([
    'username' => 'alice',
    'password' => 'AlicePass123!',
    'name' => 'Alice Chen',
    'email' => 'alice@kanboard.local',
    'role' => 'app-user',
]);
$bobId = $userModel->create([
    'username' => 'bob',
    'password' => 'BobPass123!',
    'name' => 'Bob Miller',
    'email' => 'bob@kanboard.local',
    'role' => 'app-user',
]);
$carolId = $userModel->create([
    'username' => 'carol',
    'password' => 'CarolPass123!',
    'name' => 'Carol Lin',
    'email' => 'carol@kanboard.local',
    'role' => 'app-user',
]);

$groupId = $groupModel->create('QA Review Group');

// Alice's private project (ID 1)
$pAlice = $projectModel->create([
    'name' => 'Alice Executive M&A Project 8842',
    'is_private' => 1,
    'owner_id' => $aliceId,
], $aliceId, true);
$cAlice = $columnModel->create($pAlice, 'Exec Review 8842');
$catAlice = $categoryModel->create(['project_id' => $pAlice, 'name' => 'M&A Secret 8842']);
$swAlice = $swimlaneModel->create($pAlice, 'Board Swimlane 8842');
$tAlice = $taskCreationModel->create([
    'title' => 'Confidential Acquisition Strategy 8842',
    'description' => 'Private board valuation memo 920000 USD',
    'project_id' => $pAlice,
    'column_id' => $cAlice,
    'swimlane_id' => $swAlice,
    'category_id' => $catAlice,
    'owner_id' => $aliceId,
    'creator_id' => $aliceId,
]);

// Alice's second private project (ID 2) so Alice has a valid destination when legit moving/copying
$pAliceDst = $projectModel->create([
    'name' => 'Alice Archive Project',
    'is_private' => 1,
    'owner_id' => $aliceId,
], $aliceId, true);
$colsAliceDst = $columnModel->getAll($pAliceDst);
$swsAliceDst = $swimlaneModel->getAll($pAliceDst);

// Bob's private project (ID 3)
$pBob = $projectModel->create([
    'name' => 'Bob Engineering Backlog',
    'is_private' => 1,
    'owner_id' => $bobId,
], $bobId, true);
$colsBob = $columnModel->getAll($pBob);
$swsBob = $swimlaneModel->getAll($pBob);
$tBob = $taskCreationModel->create([
    'title' => 'Bob Routine Refactor Task',
    'description' => 'Standard engineering cleanup task',
    'project_id' => $pBob,
    'column_id' => $colsBob[0]['id'],
    'swimlane_id' => $swsBob[0]['id'],
    'owner_id' => $bobId,
    'creator_id' => $bobId,
]);

// Bob's second private project (ID 4) so chooseDestination enters the non-empty projects_list branch!
$pBobDst = $projectModel->create([
    'name' => 'Bob Staging Board',
    'is_private' => 1,
    'owner_id' => $bobId,
], $bobId, true);

// Second task in Alice's project for legit internal linking
$tAlice2 = $taskCreationModel->create([
    'title' => 'Alice Supporting Checklist',
    'description' => 'Internal compliance checklist',
    'project_id' => $pAlice,
    'column_id' => $cAlice,
    'swimlane_id' => $swAlice,
    'owner_id' => $aliceId,
    'creator_id' => $aliceId,
]);

// Second task in Bob's project for move/copy tests (so T_bob stays intact for other cases)
$tBobCopy = $taskCreationModel->create([
    'title' => 'Bob Movable Sprint Item',
    'description' => 'Item used for cross-project test',
    'project_id' => $pBob,
    'column_id' => $colsBob[0]['id'],
    'swimlane_id' => $swsBob[0]['id'],
    'owner_id' => $bobId,
    'creator_id' => $bobId,
]);

echo json_encode([
    'users' => ['admin' => 1, 'alice' => (int)$aliceId, 'bob' => (int)$bobId, 'carol' => (int)$carolId],
    'group_id' => (int)$groupId,
    'projects' => [
        'alice' => (int)$pAlice,
        'alice_dst' => (int)$pAliceDst,
        'bob' => (int)$pBob,
        'bob_dst' => (int)$pBobDst,
    ],
    'alice_column_id' => (int)$cAlice,
    'alice_category_id' => (int)$catAlice,
    'alice_swimlane_id' => (int)$swAlice,
    'alice_dst_column_id' => (int)$colsAliceDst[0]['id'],
    'alice_dst_swimlane_id' => (int)$swsAliceDst[0]['id'],
    'tasks' => [
        'alice' => (int)$tAlice,
        'alice2' => (int)$tAlice2,
        'bob' => (int)$tBob,
        'bob_move' => (int)$tBobCopy,
    ],
], JSON_PRETTY_PRINT) . "\n";
