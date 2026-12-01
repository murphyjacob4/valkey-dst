local cur = server.call('GET', KEYS[1]); if (not cur) or cur == ARGV[1] then server.call('SET', KEYS[1], ARGV[2]); return 1 else return 0 end
