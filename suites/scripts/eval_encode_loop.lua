local n = tonumber(ARGV[1]); for i=1,n do server.call('HSET', KEYS[1], 'lf'..i, ARGV[2]..i) end; return server.call('HLEN', KEYS[1])
