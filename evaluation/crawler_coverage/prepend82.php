<?php
// Xdebug 3 line-coverage collector for the PHP 8.2 target applications
// (FreeScout, Kanboard, Snipe-IT).
// Enabled temporarily through xdebug.mode = coverage and auto_prepend_file in
// env/php82/php.ini while evaluation.crawler_coverage.php82 runs the crawler.
// Every request writes its Xdebug coverage map (file => line => status) to one
// JSON file under /home/lhl/dhsa/env/tmp/crawler_coverage82/.
if (function_exists('xdebug_start_code_coverage')) {
    if (function_exists('xdebug_set_filter')) {
        xdebug_set_filter(
            XDEBUG_FILTER_CODE_COVERAGE,
            XDEBUG_PATH_EXCLUDE,
            [
                '/home/lhl/dhsa/modern_apps/freescout-1.8.178/vendor/',
                '/home/lhl/dhsa/modern_apps/freescout-1.8.178/node_modules/',
                '/home/lhl/dhsa/modern_apps/freescout-1.8.178/bootstrap/cache/',
                '/home/lhl/dhsa/modern_apps/freescout-1.8.178/storage/framework/views/',
                '/home/lhl/dhsa/modern_apps/kanboard-1.2.29/vendor/',
                '/home/lhl/dhsa/modern_apps/kanboard-1.2.29/node_modules/',
                '/home/lhl/dhsa/applications/snipe/vendor/',
                '/home/lhl/dhsa/applications/snipe/node_modules/',
                '/home/lhl/dhsa/applications/snipe/bootstrap/cache/',
                '/home/lhl/dhsa/applications/snipe/storage/framework/views/',
                '/home/lhl/dhsa/evaluation/crawler_coverage/',
            ]
        );
    }
    xdebug_start_code_coverage(XDEBUG_CC_UNUSED | XDEBUG_CC_DEAD_CODE);
    register_shutdown_function(function () {
        $data = xdebug_get_code_coverage();
        if (!$data) {
            return;
        }
        $dir = '/home/lhl/dhsa/env/tmp/crawler_coverage82';
        if (!is_dir($dir)) {
            @mkdir($dir, 0777, true);
        }
        $name = sprintf(
            '%s/req_%d_%s.json',
            $dir,
            getmypid(),
            str_replace('.', '', sprintf('%.6F', microtime(true)))
        );
        $tmp = $name . '.tmp';
        if (@file_put_contents($tmp, json_encode($data)) !== false) {
            @rename($tmp, $name);
        }
    });
}
