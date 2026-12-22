package crypto_socket;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.math.BigInteger;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.SecureRandom;

public class TCP_DH_server {

    public static void main(String[] args) throws IOException, Exception {
        System.out.println("Server is running and waiting for client connection...");
        ServerSocket ss = new ServerSocket(11111);
        Socket link = ss.accept();

        BufferedReader in = new BufferedReader(new InputStreamReader(link.getInputStream()));
        PrintStream out = new PrintStream(link.getOutputStream());
        BigInteger q = new BigInteger(in.readLine());
        BigInteger a = new BigInteger(in.readLine());
        BigInteger yb = new BigInteger(in.readLine());

        SecureRandom sr = new SecureRandom();
        BigInteger xb = new BigInteger(q.bitLength() - 1, sr);
        BigInteger ya = a.modPow(xb, q);
        out.println(ya);
        String key = yb.modPow(xb, q).toString();
        System.out.println("The secret key is: " + key);
        System.out.println("Server has completed the key exchange.");
    }
}
