# Bharat Trust Log

A runnable Java 21 prototype for a synthetic, tamper-evident government records transparency log.

## Run

Requirements: JDK 21 or newer, Maven 3.9+.

```powershell
cd "C:\Users\dragh\Desktop\dyp hack"
mvn clean package
java -jar target/bharat-trust-log-1.0.0.jar
```

Open http://localhost:8080.

The first launch creates `data/bharat-trust-log.db` and adds 24 synthetic records. It contains no real citizen data.

## Demonstration

1. Use **Issue Record** to add a synthetic document.
2. Open **Citizen Verify** and verify the generated document ID.
3. Download or inspect the verification receipt and QR.
4. Use **Attack Console** to alter or delete synthetic demo data.
5. Open **Independent Monitor** to run independent root and leaf reconciliation.
6. Correct or revoke a record from the Department Dashboard.

## Prototype limitations

- SQLite is a demonstration database, not a distributed trust root.
- Private department and log keys are held in memory and are not exported to APIs.
- Offline verification proves inclusion relative to the supplied checkpoint, not global log consistency.
- This prototype does not claim production-grade government security.
