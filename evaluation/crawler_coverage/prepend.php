<?php
// Xdebug line-coverage collector for the PHP 5.6 target applications.
// Enabled temporarily through auto_prepend_file in env/php56/etc/php.ini while
// evaluation.crawler_coverage.run executes the crawler.  Every request writes
// its Xdebug coverage map (file => line => status) to one JSON file under
// /home/lhl/dhsa/env/tmp/crawler_coverage/.
if (function_exists('xdebug_start_code_coverage')) {
    xdebug_start_code_coverage(XDEBUG_CC_UNUSED | XDEBUG_CC_DEAD_CODE);
    register_shutdown_function(function () {
        $data = xdebug_get_code_coverage();
        if (!$data) {
            return;
        }
        $dir = '/home/lhl/dhsa/env/tmp/crawler_coverage';
        if (!is_dir($dir)) {
            @mkdir($dir, 0777, true);
        }
        $name = sprintf(
            '%s/req_%d_%s.json',
            $dir,
            getmypid(),
            str_replace('.', '', sprintf('%.6F', microtime(true)))
        );
        @file_put_contents($name, json_encode($data));
    });
}
