. ./lib.sh
t busybox 60 busybox busybox sh -c 'busybox --list | wc -l' &
t gcc 240 gcc:14 gcc:14 sh -c 'cd /tmp && printf "#include <stdio.h>\nint main(){puts(\"hi\");return 0;}" >h.c && gcc h.c -o h && ./h && printf "#include <pthread.h>\n#include <stdio.h>\nvoid*f(void*a){puts(\"thr\");return 0;}\nint main(){pthread_t t;pthread_create(&t,0,f,0);pthread_join(t,0);puts(\"done\");}" >p.c && gcc -pthread p.c -o p && ./p' &
t rust 300 rust:1-alpine rust:1-alpine sh -c 'cd /tmp && cargo new x -q && cd x && cargo run' &
t php 120 php:8.3-cli php:8.3-cli sh -c 'php -r "echo json_encode([1,2]),PHP_EOL;" && php -r "if(function_exists(\"pcntl_fork\")){\$p=pcntl_fork();if(\$p==0){echo \"child\\n\";exit(0);}pcntl_waitpid(\$p,\$s);echo \"parent\\n\";}else echo \"nopcntl\\n\";"' &
t ruby 120 ruby:3.3-alpine ruby:3.3-alpine ruby -e 't=Thread.new{puts "thr"};t.join; pid=fork{puts "child"}; Process.wait(pid); puts "ok"' &
t perl 120 perl:5 perl:5 perl -e 'my $p=fork; if(!$p){print "child\n";exit 0} waitpid($p,0); print "parent\n"; use JSON::PP; print encode_json([1]),"\n"' &
wait
