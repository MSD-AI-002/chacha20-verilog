OUT = chacha20.vvp
SRC = chacha20.v

all: run

build:
	iverilog -o $(OUT) $(SRC)

run: build
	vvp $(OUT)

clean:
	rm -f $(OUT)
