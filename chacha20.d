import std.stdio;

	extern(C) 
	{
		//void* memcpy(scope return void* s1, scope const(void*) s2, ulong n) pure nothrow @nogc;
		int printf(scope const(char*) format, ...);
	}


static void u32t8le(uint v, ubyte[] p) 
{
    p[0] = v & 0xff;
    p[1] = (v >> 8) & 0xff;
    p[2] = (v >> 16) & 0xff;
    p[3] = (v >> 24) & 0xff;
}

static uint u8t32le(ubyte[] p) 
{
    uint value = p[3];

    value = (value << 8) | p[2];
    value = (value << 8) | p[1];
    value = (value << 8) | p[0];

    return value;
}

static uint rotl32(uint x, int n) 
{
    return x << n | (x >> (-n & 31));
}

static void chacha20_quarterround(ref uint[16] x, int a, int b, int c, int d) 
{
    x[a] += x[b]; x[d] = rotl32(x[d] ^ x[a], 16);
    x[c] += x[d]; x[b] = rotl32(x[b] ^ x[c], 12);
    x[a] += x[b]; x[d] = rotl32(x[d] ^ x[a],  8);
    x[c] += x[d]; x[b] = rotl32(x[b] ^ x[c],  7);
}

static void chacha20_serialize(ref uint[16] inbuf, ref ubyte[64] outbuf) 
{
    for (int i = 0; i < 16; i++) 
    {
        //u32t8le(inbuf[i], outbuf.ptr + (i << 2));
        u32t8le(inbuf[i], outbuf[i*4..i*4+4]);
    }
}

static void chacha20_block(ref uint[16] inbuf, ref ubyte[64] outbuf, int num_rounds) 
{
    uint[16] x = inbuf;

    //memcpy(x.ptr, inbuf.ptr, uint.sizeof * 16);

    for (int i = num_rounds; i > 0; i -= 2) 
    {
        chacha20_quarterround(x, 0, 4,  8, 12);
        chacha20_quarterround(x, 1, 5,  9, 13);
        chacha20_quarterround(x, 2, 6, 10, 14);
        chacha20_quarterround(x, 3, 7, 11, 15);
        chacha20_quarterround(x, 0, 5, 10, 15);
        chacha20_quarterround(x, 1, 6, 11, 12);
        chacha20_quarterround(x, 2, 7,  8, 13);
        chacha20_quarterround(x, 3, 4,  9, 14);
    }

    for (int i = 0; i < 16; i++) 
    {
        x[i] += inbuf[i];
    }

    chacha20_serialize(x, outbuf);
}

static void chacha20_init_state(ref uint[16] s, ubyte[32] key, uint counter, ubyte[12] nonce) 
{
    s[0] = 0x61707865;
    s[1] = 0x3320646e;
    s[2] = 0x79622d32;
    s[3] = 0x6b206574;

    for (int i = 0; i < 8; i++) 
    {
        s[4 + i] = u8t32le(key[i*4..i*4+4]);
    }

    s[12] = counter;

    for (int i = 0; i < 3; i++) 
    {
        s[13 + i] = u8t32le(nonce[i*4..i*4+4]);
    }
}

void chacha20_xor(ubyte[32] key, uint counter, ubyte[12] nonce, ubyte[] inbuf, ubyte[] outbuf) 
{
    uint[16] s;
    ubyte[64] block;
    
    int length = cast(int) inbuf.length;

    chacha20_init_state(s, key, counter, nonce);

    for (int i = 0; i < length; i += 64) 
    {
        chacha20_block(s, block, 20);
        s[12]++;

        for (int j = i; j < i + 64; j++) 
        {
            if (j >= length) 
            {
                break;
            }
            outbuf[j] = inbuf[j] ^ block[j - i];
        }
    }
}

void main()
{
    int i;

    ubyte[32] key = [
        0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13,
        0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b,
        0x1c, 0x1d, 0x1e, 0x1f
    ];

    ubyte[12] nonce = [
        0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00
    ];

    ubyte[114] input = [
        0x4c, 0x61, 0x64, 0x69, 0x65, 0x73, 0x20, 0x61, 0x6e, 0x64, 0x20, 0x47, 0x65, 0x6e, 0x74, 0x6c,
        0x65, 0x6d, 0x65, 0x6e, 0x20, 0x6f, 0x66, 0x20, 0x74, 0x68, 0x65, 0x20, 0x63, 0x6c, 0x61, 0x73,
        0x73, 0x20, 0x6f, 0x66, 0x20, 0x27, 0x39, 0x39, 0x3a, 0x20, 0x49, 0x66, 0x20, 0x49, 0x20, 0x63,
        0x6f, 0x75, 0x6c, 0x64, 0x20, 0x6f, 0x66, 0x66, 0x65, 0x72, 0x20, 0x79, 0x6f, 0x75, 0x20, 0x6f,
        0x6e, 0x6c, 0x79, 0x20, 0x6f, 0x6e, 0x65, 0x20, 0x74, 0x69, 0x70, 0x20, 0x66, 0x6f, 0x72, 0x20,
        0x74, 0x68, 0x65, 0x20, 0x66, 0x75, 0x74, 0x75, 0x72, 0x65, 0x2c, 0x20, 0x73, 0x75, 0x6e, 0x73,
        0x63, 0x72, 0x65, 0x65, 0x6e, 0x20, 0x77, 0x6f, 0x75, 0x6c, 0x64, 0x20, 0x62, 0x65, 0x20, 0x69,
        0x74, 0x2e
    ];

    ubyte[114] encrypt;
    ubyte[114] decrypt;

    chacha20_xor(key, 1, nonce, input, encrypt);
    chacha20_xor(key, 1, nonce, encrypt, decrypt);

    printf("\nkey:");
    for (i = 0; i < 32; i++) {
        if (!(i % 16)) {
            printf("\n");
        }
        printf("%02x ", key[i]);
    }

    printf("\n\nnonce:\n");
    for (i = 0; i < 12; i++) {
        printf("%02x ", nonce[i]);
    }

    printf("\n\nplaintext:");
    for (i = 0; i < 114; i++) {
        if (!(i % 16)) {
            printf("\n");
        }
        printf("%02x ", input[i]);
    }

    printf("\n\nencrypted:");
    for (i = 0; i < 114; i++) {
        if (!(i % 16)) {
            printf("\n");
        }
        printf("%02x ", encrypt[i]);
    }

    printf("\n\ndecrypted:");
    for (i = 0; i < 114; i++) {
        if (!(i % 16)) {
            printf("\n");
        }
        printf("%02x ", decrypt[i]);
    }

    printf("\n");
}