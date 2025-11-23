module chacha20_core (
    input  wire         clk,
    input  wire         rst_n,
    input  wire         start,
    input  wire [255:0] key,
    input  wire [95:0]  nonce,
    input  wire [31:0]  counter,
    output reg  [511:0] keystream,
    output reg          valid
);

    localparam [31:0] C0 = 32'h61707865;
    localparam [31:0] C1 = 32'h3320646e;
    localparam [31:0] C2 = 32'h79622d32;
    localparam [31:0] C3 = 32'h6b206574;

    reg [31:0] state_init [0:15];
    reg [31:0] working [0:15];
    reg [31:0] tmp [0:15];
    reg [3:0] round_idx;
    reg busy;
    integer i;
    
    function [31:0] rotl32;
        input [31:0] x;
        input integer s;
        begin
            rotl32 = ((x << s) | (x >> (32-s)));
        end
    endfunction

    task quarter_round;
        inout [31:0] a, b, c, d;
        reg [31:0] new_a, new_b, new_c, new_d;
        begin
            new_a = a + b;
            new_d = rotl32(d ^ new_a, 16);
            new_c = c + new_d;
            new_b = rotl32(b ^ new_c, 12);
            new_a = new_a + new_b;
            new_d = rotl32(new_d ^ new_a, 8);
            new_c = new_c + new_d;
            new_b = rotl32(new_b ^ new_c, 7);
            a = new_a;
            b = new_b;
            c = new_c;
            d = new_d;
        end
    endtask

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            busy <= 1'b0;
            round_idx <= 4'd0;
            valid <= 1'b0;
            keystream <= 512'd0;
            for (i=0;i<16;i=i+1) begin
                state_init[i] <= 32'd0;
                working[i] <= 32'd0;
            end
        end else begin
            valid <= 1'b0;
            if (start && !busy) begin
                state_init[0] <= C0;
                state_init[1] <= C1;
                state_init[2] <= C2;
                state_init[3] <= C3;
                for (i=0;i<8;i=i+1) state_init[4+i] <= key[i*32 +: 32];
                state_init[12] <= counter;
                state_init[13] <= nonce[31:0];
                state_init[14] <= nonce[63:32];
                state_init[15] <= nonce[95:64];

                working[0] <= C0;
                working[1] <= C1;
                working[2] <= C2;
                working[3] <= C3;
                for (i=0;i<8;i=i+1) working[4+i] <= key[i*32 +: 32];
                working[12] <= counter;
                working[13] <= nonce[31:0];
                working[14] <= nonce[63:32];
                working[15] <= nonce[95:64];

                round_idx <= 4'd0;
                busy <= 1'b1;
            end else if (busy) begin
                // Copy working to tmp
                for (i=0;i<16;i=i+1) tmp[i] = working[i];
                
                // Column rounds
                quarter_round(tmp[0], tmp[4], tmp[8], tmp[12]);
                quarter_round(tmp[1], tmp[5], tmp[9], tmp[13]);
                quarter_round(tmp[2], tmp[6], tmp[10], tmp[14]);
                quarter_round(tmp[3], tmp[7], tmp[11], tmp[15]);
                
                // Diagonal rounds
                quarter_round(tmp[0], tmp[5], tmp[10], tmp[15]);
                quarter_round(tmp[1], tmp[6], tmp[11], tmp[12]);
                quarter_round(tmp[2], tmp[7], tmp[8], tmp[13]);
                quarter_round(tmp[3], tmp[4], tmp[9], tmp[14]);
                
                // Update working
                for (i=0;i<16;i=i+1) working[i] <= tmp[i];

                if (round_idx == 4'd9) begin
                    for (i=0;i<16;i=i+1)
                        keystream[(i*32) +: 32] <= tmp[i] + state_init[i];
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
        // Key in little-endian byte order for ChaCha20
        key = 256'h1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100;
        // Nonce in little-endian byte order
        nonce = 96'h000000004a00000009000000;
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
        $display("\nInitial state (should match Python):");
        $display("State[0-3]:  %08x %08x %08x %08x", uut.state_init[0], uut.state_init[1], uut.state_init[2], uut.state_init[3]);
        $display("State[4-7]:  %08x %08x %08x %08x", uut.state_init[4], uut.state_init[5], uut.state_init[6], uut.state_init[7]);
        $display("State[8-11]: %08x %08x %08x %08x", uut.state_init[8], uut.state_init[9], uut.state_init[10], uut.state_init[11]);
        $display("State[12-15]: %08x %08x %08x %08x", uut.state_init[12], uut.state_init[13], uut.state_init[14], uut.state_init[15]);
        
        $display("\nPlaintext (ASCII):");
        for (j=0;j<64;j=j+1) begin
            if (plaintext[(j*8)+:8] != 8'd0)
                $write("%c", plaintext[(j*8)+:8]);
        end
        $display("");

        $display("Ciphertext (hex, first 16 bytes):");
        for (j=0;j<16;j=j+1) begin
            $write("%02x ", ciphertext[(j*8) +: 8]);
        end
        $display("");
        
        $display("Expected (Python):  58 b4 ab a8 9e 1b 0e 5a 02 43 99 3f f7 65 22 90");

        $display("\nDecrypted (ASCII):");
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
