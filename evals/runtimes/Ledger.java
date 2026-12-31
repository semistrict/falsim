public class Ledger {
    static int balance = 300;

    static void credit(int amount) {
        balance += amount;
        System.out.println("credit " + balance);
    }

    public static void main(String[] args) {
        credit(25);
        credit(50);
    }
}
