<?php
require '/home/lhl/dhsa/modern_apps/freescout-1.8.178/vendor/autoload.php';
$app = require '/home/lhl/dhsa/modern_apps/freescout-1.8.178/bootstrap/app.php';
$app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();

use App\Conversation;
use App\Customer;
use App\Email;
use App\Folder;
use App\Mailbox;
use App\MailboxUser;
use App\Option;
use App\Thread;
use App\User;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;

DB::statement('SET FOREIGN_KEY_CHECKS=0');
foreach ([
    'attachments', 'threads', 'conversation_folder', 'conversations',
    'emails', 'customer_channel', 'customers', 'folders', 'mailbox_user',
    'mailboxes', 'subscriptions', 'followers', 'notifications',
    'activity_logs', 'send_logs', 'users'
] as $table) {
    DB::table($table)->truncate();
}
DB::statement('SET FOREIGN_KEY_CHECKS=1');

// Enable customer visibility limit option
Option::set('limit_user_customer_visibility', 1);

// 1. Admin (id=1)
$admin = new User();
$admin->first_name = 'Admin';
$admin->last_name = 'Root';
$admin->email = 'admin@freescout.local';
$admin->password = Hash::make('AdminPass123!');
$admin->role = User::ROLE_ADMIN;
$admin->status = User::STATUS_ACTIVE;
$admin->timezone = 'UTC';
$admin->save();

// 2. Alice (id=2, regular user in Executive Mailbox #1)
$alice = new User();
$alice->first_name = 'Alice';
$alice->last_name = 'Exec';
$alice->email = 'alice@freescout.local';
$alice->password = Hash::make('AlicePass123!');
$alice->role = User::ROLE_USER;
$alice->status = User::STATUS_ACTIVE;
$alice->timezone = 'UTC';
$alice->save();

// 3. Bob (id=3, regular user ONLY in Support Mailbox #2)
$bob = new User();
$bob->first_name = 'Bob';
$bob->last_name = 'Support';
$bob->email = 'bob@freescout.local';
$bob->password = Hash::make('BobPass123!');
$bob->role = User::ROLE_USER;
$bob->status = User::STATUS_ACTIVE;
$bob->timezone = 'UTC';
$bob->save();

// 4. Mgr (id=4, regular user with mailbox-manager access ONLY on Mailbox #1; NOT app admin)
$mgr = new User();
$mgr->first_name = 'Morgan';
$mgr->last_name = 'Manager';
$mgr->email = 'mgr@freescout.local';
$mgr->password = Hash::make('MgrPass123!');
$mgr->role = User::ROLE_USER;
$mgr->status = User::STATUS_ACTIVE;
$mgr->timezone = 'UTC';
$mgr->save();

// Mailbox #1: Executive Legal Mailbox
$mExec = new Mailbox();
$mExec->name = 'Executive Legal Desk';
$mExec->email = 'legal@freescout.local';
$mExec->save();
$mExec->createPublicFolders();
$mExec->createAdminPersonalFolders();

// Mailbox #2: Public Support Mailbox
$mSupp = new Mailbox();
$mSupp->name = 'General Support Desk';
$mSupp->email = 'support@freescout.local';
$mSupp->save();
$mSupp->createPublicFolders();
$mSupp->createAdminPersonalFolders();

// Attach mailbox permissions
$alice->mailboxes()->attach($mExec->id);
$alice->syncPersonalFolders([$mExec->id]);

$bob->mailboxes()->attach($mSupp->id);
$bob->syncPersonalFolders([$mSupp->id]);

// Mgr manages Mailbox #1 (mailbox_id=1) — triggers UserPolicy::update canManageMailbox($model->id) confusion for User #1!
$mgr->mailboxes()->attach($mExec->id, ['access' => json_encode(['settings'])]);
$mgr->syncPersonalFolders([$mExec->id]);

// Customers
$custExec = Customer::create('evelyn.vip7731@client.local', [
    'first_name' => 'Evelyn',
    'last_name' => 'Confidential7731',
    'company' => 'Helios Executive Holdings 7731',
    'job_title' => 'Chief Counsel 7731',
    'notes' => 'Private settlement VIP contact 7731',
]);

$custSupp = Customer::create('sam.support@client.local', [
    'first_name' => 'Sam',
    'last_name' => 'Standard',
    'company' => 'Acme Support Client',
    'job_title' => 'Engineer',
    'notes' => 'Routine support customer',
]);

$folderExec = Folder::where('mailbox_id', $mExec->id)->where('type', Folder::TYPE_UNASSIGNED)->first();
$folderSupp = Folder::where('mailbox_id', $mSupp->id)->where('type', Folder::TYPE_UNASSIGNED)->first();

// Executive conversation & secret thread in Mailbox #1
$convExec = new Conversation();
$convExec->number = 1001;
$convExec->type = Conversation::TYPE_EMAIL;
$convExec->status = Conversation::STATUS_ACTIVE;
$convExec->state = Conversation::STATE_PUBLISHED;
$convExec->subject = 'Executive Legal Settlement 7731';
$convExec->preview = 'Board approved confidential settlement of 4.2M USD (Ref 7731)';
$convExec->mailbox_id = $mExec->id;
$convExec->folder_id = $folderExec->id;
$convExec->customer_id = $custExec->id;
$convExec->customer_email = 'evelyn.vip7731@client.local';
$convExec->created_by_user_id = $alice->id;
$convExec->user_id = $alice->id;
$convExec->source_via = Conversation::PERSON_CUSTOMER;
$convExec->source_type = Conversation::SOURCE_TYPE_EMAIL;
$convExec->save();

$threadExec = new Thread();
$threadExec->conversation_id = $convExec->id;
$threadExec->type = Thread::TYPE_CUSTOMER;
$threadExec->status = Thread::STATUS_ACTIVE;
$threadExec->state = Thread::STATE_PUBLISHED;
$threadExec->body = 'Confidential legal terms: wire 4.2M USD to escrow account 7731.';
$threadExec->from = 'evelyn.vip7731@client.local';
$threadExec->customer_id = $custExec->id;
$threadExec->created_by_customer_id = $custExec->id;
$threadExec->source_via = Thread::PERSON_CUSTOMER;
$threadExec->source_type = Thread::SOURCE_TYPE_EMAIL;
$threadExec->first = 1;
$threadExec->save();

$convExec->folders()->sync([$folderExec->id]);

// Support conversation & thread in Mailbox #2
$convSupp = new Conversation();
$convSupp->number = 1002;
$convSupp->type = Conversation::TYPE_EMAIL;
$convSupp->status = Conversation::STATUS_ACTIVE;
$convSupp->state = Conversation::STATE_PUBLISHED;
$convSupp->subject = 'Password Reset Inquiry';
$convSupp->preview = 'Hello support team, please help reset my login.';
$convSupp->mailbox_id = $mSupp->id;
$convSupp->folder_id = $folderSupp->id;
$convSupp->customer_id = $custSupp->id;
$convSupp->customer_email = 'sam.support@client.local';
$convSupp->created_by_user_id = $bob->id;
$convSupp->user_id = $bob->id;
$convSupp->source_via = Conversation::PERSON_CUSTOMER;
$convSupp->source_type = Conversation::SOURCE_TYPE_EMAIL;
$convSupp->save();

$threadSupp = new Thread();
$threadSupp->conversation_id = $convSupp->id;
$threadSupp->type = Thread::TYPE_CUSTOMER;
$threadSupp->status = Thread::STATUS_ACTIVE;
$threadSupp->state = Thread::STATE_PUBLISHED;
$threadSupp->body = 'Hello support team, I need a standard password reset link.';
$threadSupp->from = 'sam.support@client.local';
$threadSupp->customer_id = $custSupp->id;
$threadSupp->created_by_customer_id = $custSupp->id;
$threadSupp->source_via = Thread::PERSON_CUSTOMER;
$threadSupp->source_type = Thread::SOURCE_TYPE_EMAIL;
$threadSupp->first = 1;
$threadSupp->save();

$convSupp->folders()->sync([$folderSupp->id]);

\Illuminate\Support\Facades\Cache::flush();

echo json_encode([
    'users' => [
        'admin' => (int)$admin->id,
        'alice' => (int)$alice->id,
        'bob' => (int)$bob->id,
        'mgr' => (int)$mgr->id,
    ],
    'mailboxes' => ['exec' => (int)$mExec->id, 'supp' => (int)$mSupp->id],
    'customers' => ['exec' => (int)$custExec->id, 'supp' => (int)$custSupp->id],
    'conversations' => ['exec' => (int)$convExec->id, 'supp' => (int)$convSupp->id],
    'threads' => ['exec' => (int)$threadExec->id, 'supp' => (int)$threadSupp->id],
], JSON_PRETTY_PRINT) . "\n";
