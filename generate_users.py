import bcrypt
import random
import string
from multiprocessing import Pool, cpu_count
import psycopg2
from psycopg2.extras import execute_batch

# =========================
# CONFIG
# =========================

NUM_USERS = 500000
BCRYPT_ROUNDS = 8

DB_CONFIG = {
    "host": "localhost",
    "database": "database name here",
    "user": "postgres",
    "password": "db password here",
    "port": 5432
}

BATCH_SIZE = 5000

# =========================
# HELPERS
# =========================

def random_string(length=12):
    return ''.join(
        random.choices(
            string.ascii_letters + string.digits,
            k=length
        )
    )

# =========================
# USER GENERATION
# =========================

def generate_user(index):
    username = f"User{index}"
    email = f"user{index}@example.com"

    password = random_string()

    salt = bcrypt.gensalt(rounds=BCRYPT_ROUNDS)

    password_hash = bcrypt.hashpw(
        password.encode(),
        salt
    ).decode()

    verified = random.choice([True, False])

    verification_token = (
        None if verified else random_string(64)
    )

    return (
        username,
        email,
        password_hash,
        salt.decode(),
        verified,
        verification_token,
        None,  # reset_token
        None   # reset_token_expiry
    )

# =========================
# MAIN
# =========================

def main():

    print(f"Using {cpu_count()} CPU cores...")

    # Generate users in parallel
    with Pool(cpu_count()) as pool:
        users = pool.map(
            generate_user,
            range(1, NUM_USERS + 1)
        )

    print("Connecting to PostgreSQL...")

    conn = psycopg2.connect(**DB_CONFIG)

    cursor = conn.cursor()

    print("Inserting users into database...")

    insert_query = """
INSERT INTO users (
    username,
    email,
    password_hash,
    salt,
    verified,
    verification_token,
    reset_token,
    reset_token_expiry
)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
ON CONFLICT (username) DO NOTHING
"""

    # Batch inserts for speed
    for i in range(0, len(users), BATCH_SIZE):

        batch = users[i:i + BATCH_SIZE]

        execute_batch(
            cursor,
            insert_query,
            batch
        )

        conn.commit()

        print(
            f"Inserted "
            f"{min(i + BATCH_SIZE, NUM_USERS)}"
            f"/{NUM_USERS}"
        )

    cursor.close()
    conn.close()

    print(f"Successfully inserted {NUM_USERS} users.")

# =========================
# ENTRY
# =========================

if __name__ == "__main__":
    main()