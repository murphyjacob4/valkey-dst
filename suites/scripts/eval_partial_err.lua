server.call('SET', KEYS[1], ARGV[1]); return server.call('INCR', KEYS[2])
