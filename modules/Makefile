# 编译恶意 Redis 模块 exp.so
# 依赖: gcc, redismodule.h (已放在本目录)

CC ?= gcc
CFLAGS ?= -Wall -O2 -fPIC -I.
LDFLAGS ?= -shared

TARGET = exp.so

all: $(TARGET)

$(TARGET): exp.c redismodule.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ exp.c

clean:
	rm -f $(TARGET)

.PHONY: all clean
