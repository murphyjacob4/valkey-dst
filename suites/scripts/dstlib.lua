#!lua name=dstlib
server.register_function('dst_get_set', function(KEYS, ARGV) local old = server.call('GET', KEYS[1]); server.call('SET', KEYS[1], ARGV[1]); return {old, ARGV[1]} end)
server.register_function{function_name='dst_ro_get2', callback=function(KEYS, ARGV) return {server.call('GET', KEYS[1]), server.call('GET', KEYS[2])} end, flags={'no-writes'}}
server.register_function('dst_multi_rmw', function(KEYS, ARGV) server.call('SET', KEYS[1], ARGV[1]); server.call('HSET', KEYS[2], ARGV[2], ARGV[3]); server.call('RPUSH', KEYS[3], ARGV[1]); return server.call('LLEN', KEYS[3]) end)
server.register_function('dst_partial_err', function(KEYS, ARGV) server.call('SET', KEYS[1], ARGV[1]); return server.call('INCR', KEYS[2]) end)
