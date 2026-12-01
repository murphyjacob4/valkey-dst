#!lua name=dsttmp
server.register_function{function_name='dst_tmp_read', callback=function(KEYS, ARGV) return {'v2', server.call('GET', KEYS[1])} end, flags={'no-writes'}}
