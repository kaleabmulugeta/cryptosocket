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

    public static void listenSocket(Socket link, String key) throws Exception {
        String msg = null;
        try {
            // read data sent over the socket connection from the client program.
            BufferedReader in = new BufferedReader(new InputStreamReader(link.getInputStream()));

            // send the data received from the client back to the server.
            PrintWriter out = new PrintWriter(link.getOutputStream(), true);

            int numMessages = 0;
            String message = helpers.decrypt(in.readLine(), key);

            while (!message.equals("close")) {

                System.out.println("Message recieved.");
                numMessages++;
                out.println(helpers.encrypt("Message " + numMessages + ": " + message, key));
                msg = in.readLine();
                message = helpers.decrypt(msg, key);
            }

        } catch (IOException e) {
            System.out.println("Message is not recieved");
        }
    }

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
        listenSocket(link, key);
    }
}
