import os


def main():
    print("ready", os.getenv("APP_PORT", "missing"))
    print("token=supersecretvalue")


if __name__ == "__main__":
    main()
