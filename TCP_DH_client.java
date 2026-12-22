package crypto_socket;

import java.io.*;
import java.math.BigInteger;
import java.net.Socket;
import java.security.SecureRandom;

public class TCP_DH_client {
    public static int keyLength = 128;

    public static String exchange_key(Socket link) throws Exception {
        try {
            BufferedReader in = new BufferedReader(
                    new InputStreamReader(link.getInputStream()));
            PrintStream out = new PrintStream(link.getOutputStream(), true);
            SecureRandom sr = new SecureRandom();
            BigInteger q = new BigInteger(keyLength, 10, sr);
            BigInteger a = new BigInteger(keyLength - 1, sr);

            // Generate private exponent
            BigInteger xb = new BigInteger(keyLength - 1, sr);

            // Calculate client's public value
            BigInteger yb = a.modPow(xb, q);

            // Send public value to server
            out.println(q);
            out.println(a);
            out.println(yb);

            // Receive server's public value
            BigInteger ya = new BigInteger(in.readLine());

            // Calculate shared secret
            BigInteger key = ya.modPow(xb, q);

            return key.toString();

        } catch (IOException | IllegalArgumentException e) {
            System.out.println("Error during key exchange: " + e.getMessage());
            return null;
        }
    }

    public static void main(String[] args) throws Exception {
        String host = "localhost";
        int port = 11111;

        Socket link = new Socket(host, port);
        String secretKey = exchange_key(link);
        System.out.println("The secret key is: " + secretKey);

        try {

            BufferedReader in = new BufferedReader(new InputStreamReader(link.getInputStream()));
            PrintWriter out = new PrintWriter(link.getOutputStream(), true);

            BufferedReader userentry = new BufferedReader(new InputStreamReader(System.in));

            String response, msg;
            String message = "";

            while (true) {

                System.out.print("Enter message:");
                message = userentry.readLine();
                out.println(helpers.encrypt(message, secretKey));
                if (message.equals("close")) {
                    break;
                }
                msg = in.readLine();
                response = helpers.decrypt(msg, secretKey);
                System.out.println("\nSERVER>" + response);

            }

        } catch (IOException e) {
            System.out.println("Message is not sent.");
        }
    }
}
