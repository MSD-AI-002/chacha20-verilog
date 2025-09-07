module chacha20_core (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire [255:0] key,    // 256-bit key (8 * 32-bit words)
    input  wire [95:0]  nonce,  // 96-bit nonce (3 * 32-bit words)
    input  wire [31:0]  counter,// 32-bit block counter
    output reg  [511:0] keystream, // 64 bytes output block
    output reg          valid
);

    // constants
    localparam [31:0] C0 = 32'h61707865;
    localparam [31:0] C1 = 32'h3320646e;
    localparam [31:0] C2 = 32'h79622d32;
    localparam [31:0] C3 = 32'h6b206574;

    // state registers
    reg [31:0] state_init [0:15];
    reg [31:0] working    [0:15];
    reg [31:0] state_out  [0:15];
    reg [31:0] tmp        [0:15];

    reg [31:0] w0, w1, w2, w3;
    reg [3:0] round_idx;
    reg busy;

    integer i;

    // rotation function
    function [31:0] rotl32;
        input [31:0] x;
        input integer s;
        begin
            rotl32 = ((x << s) | (x >> (32-s)));
        end
    endfunction

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            busy <= 1'b0;
            round_idx <= 4'd0;
            valid <= 1'b0;
            keystream <= 512'd0;
            for (i=0;i<16;i=i+1) begin
                state_init[i] <= 32'd0;
                working[i] <= 32'd0;
                state_out[i] <= 32'd0;
                tmp[i] <= 32'd0;
            end
        end else begin
            valid <= 1'b0;
            if (start && !busy) begin
                // load initial state
                state_init[0] <= C0;
                state_init[1] <= C1;
                state_init[2] <= C2;
                state_init[3] <= C3;
                for (i=0;i<8;i=i+1) begin
                    state_init[4+i] <= key[i*32 +: 32];
                end
                state_init[12] <= counter;
                state_init[13] <= nonce[31:0];
                state_init[14] <= nonce[63:32];
                state_init[15] <= nonce[95:64];

                for (i=0;i<16;i=i+1) begin
                    working[i] <= state_init[i];
                end

                round_idx <= 4'd0;
                busy <= 1'b1;
            end else if (busy) begin
                for (i=0;i<16;i=i+1) tmp[i] = working[i];

                // --- Column round ---
                w0 = tmp[0] + tmp[4]; tmp[12] = rotl32(tmp[12] ^ w0, 16);
                w3 = tmp[12] + tmp[0]; tmp[8]  = rotl32(tmp[8]  ^ w3, 12);
                w2 = tmp[8] + tmp[12]; tmp[4]  = rotl32(tmp[4]  ^ w2, 8);
                w1 = tmp[4] + tmp[8]; tmp[0]  = rotl32(tmp[0]  ^ w1, 7);

                w0 = tmp[1] + tmp[5]; tmp[13] = rotl32(tmp[13] ^ w0, 16);
                w3 = tmp[13] + tmp[1]; tmp[9]  = rotl32(tmp[9]  ^ w3, 12);
                w2 = tmp[9] + tmp[13]; tmp[5]  = rotl32(tmp[5]  ^ w2, 8);
                w1 = tmp[5] + tmp[9]; tmp[1]  = rotl32(tmp[1]  ^ w1, 7);

                w0 = tmp[2] + tmp[6]; tmp[14] = rotl32(tmp[14] ^ w0, 16);
                w3 = tmp[14] + tmp[2]; tmp[10] = rotl32(tmp[10] ^ w3, 12);
                w2 = tmp[10] + tmp[14]; tmp[6]  = rotl32(tmp[6]  ^ w2, 8);
                w1 = tmp[6] + tmp[10]; tmp[2]  = rotl32(tmp[2]  ^ w1, 7);

                w0 = tmp[3] + tmp[7]; tmp[15] = rotl32(tmp[15] ^ w0, 16);
                w3 = tmp[15] + tmp[3]; tmp[11] = rotl32(tmp[11] ^ w3, 12);
                w2 = tmp[11] + tmp[15]; tmp[7]  = rotl32(tmp[7]  ^ w2, 8);
                w1 = tmp[7] + tmp[11]; tmp[3]  = rotl32(tmp[3]  ^ w1, 7);

                // --- Diagonal round ---
                w0 = tmp[0] + tmp[5]; tmp[15] = rotl32(tmp[15] ^ w0, 16);
                w3 = tmp[15] + tmp[0]; tmp[10] = rotl32(tmp[10] ^ w3, 12);
                w2 = tmp[10] + tmp[15]; tmp[5]  = rotl32(tmp[5]  ^ w2, 8);
                w1 = tmp[5] + tmp[10]; tmp[0]  = rotl32(tmp[0]  ^ w1, 7);

                w0 = tmp[1] + tmp[6]; tmp[12] = rotl32(tmp[12] ^ w0, 16);
                w3 = tmp[12] + tmp[1]; tmp[11] = rotl32(tmp[11] ^ w3, 12);
                w2 = tmp[11] + tmp[12]; tmp[6]  = rotl32(tmp[6]  ^ w2, 8);
                w1 = tmp[6] + tmp[11]; tmp[1]  = rotl32(tmp[1]  ^ w1, 7);

                w0 = tmp[2] + tmp[7]; tmp[13] = rotl32(tmp[13] ^ w0, 16);
                w3 = tmp[13] + tmp[2]; tmp[8]  = rotl32(tmp[8]  ^ w3, 12);
                w2 = tmp[8] + tmp[13]; tmp[7]  = rotl32(tmp[7]  ^ w2, 8);
                w1 = tmp[7] + tmp[8];  tmp[2]  = rotl32(tmp[2]  ^ w1, 7);

                w0 = tmp[3] + tmp[4]; tmp[14] = rotl32(tmp[14] ^ w0, 16);
                w3 = tmp[14] + tmp[3]; tmp[9]  = rotl32(tmp[9]  ^ w3, 12);
                w2 = tmp[9] + tmp[14]; tmp[4]  = rotl32(tmp[4]  ^ w2, 8);
                w1 = tmp[4] + tmp[9];  tmp[3]  = rotl32(tmp[3]  ^ w1, 7);

                for (i=0;i<16;i=i+1) working[i] <= tmp[i];

                if (round_idx == 4'd9) begin
                    for (i=0;i<16;i=i+1) begin
                        state_out[i] <= working[i] + state_init[i];
                        keystream[(i*32) +: 32] <= working[i] + state_init[i];
                    end
                    valid <= 1'b1;
                    busy <= 1'b0;
                end else begin
                    round_idx <= round_idx + 1'b1;
                end
            end
        end
    end
endmodule

module chacha20_xor (
    input  wire [511:0] data_in,
    input  wire [511:0] keystream,
    output wire [511:0] data_out
);
    assign data_out = data_in ^ keystream;
endmodule

// Testbench
module tb_chacha20;
    reg clk;
    reg rst_n;
    reg start;
    reg [255:0] key;
    reg [95:0]  nonce;
    reg [31:0]  counter;
    wire [511:0] keystream;
    wire valid;

    reg [511:0] plaintext;
    wire [511:0] ciphertext;
    wire [511:0] decrypted;

    integer j;
    integer fd, r;
    reg [7:0] text_buf [0:63];

    chacha20_core uut (
        .clk(clk),
        .rst_n(rst_n),
        .start(start),
        .key(key),
        .nonce(nonce),
        .counter(counter),
        .keystream(keystream),
        .valid(valid)
    );

    chacha20_xor xor_enc (
        .data_in(plaintext),
        .keystream(keystream),
        .data_out(ciphertext)
    );

    chacha20_xor xor_dec (
        .data_in(ciphertext),
        .keystream(keystream),
        .data_out(decrypted)
    );

    initial begin
        clk = 0;
        forever #5 clk = ~clk;
    end

    initial begin
        rst_n = 0;
        start = 0;
        key = 256'h000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f;
        nonce = 96'h000000090000004a00000000;
        counter = 32'h00000001;

        fd = $fopen("plaintext.txt", "r");
        if (fd == 0) begin
            $display("ERROR: cannot open plaintext.txt");
            $finish;
        end

        for (j = 0; j < 64; j = j + 1) begin
            r = $fgetc(fd);
            if (r == -1 || r == 10) begin
                text_buf[j] = 8'd0;
            end else begin
                text_buf[j] = r[7:0];
            end
        end
        $fclose(fd);

        plaintext = 512'd0;
        for (j = 0; j < 64; j = j + 1) begin
            plaintext[j*8 +: 8] = text_buf[j];
        end

        #20 rst_n = 1;
        #20 start = 1;
        #10 start = 0;

        wait (valid == 1'b1);

        $display("==== Encryption/Decryption Test ====");
        $display("Plaintext (ASCII):");
        for (j=0;j<64;j=j+1) begin
            if (plaintext[(j*8)+:8] != 8'd0)
                $write("%c", plaintext[(j*8)+:8]);
        end
        $display("");

        $display("Ciphertext (hex, all 64 bytes):");
        for (j=0;j<64;j=j+1) begin
            $write("%02x ", ciphertext[(j*8) +: 8]);
            if ((j+1)%16==0) $display("");
        end

        $display("Decrypted (ASCII):");
        for (j=0;j<64;j=j+1) begin
            if (decrypted[(j*8)+:8] != 8'd0)
                $write("%c", decrypted[(j*8)+:8]);
        end
        $display("");

        if (plaintext == decrypted)
            $display("PASS: Decryption matches plaintext");
        else
            $display("FAIL: Mismatch");

        $finish;
    end
endmodule
