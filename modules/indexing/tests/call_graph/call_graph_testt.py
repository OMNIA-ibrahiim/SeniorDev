import math

if __package__:
    from .helper import add
else:
    from helper import add


def main():
    result = add(2, 3)
    value = math.sqrt(result)
    return value


def unused_function():
    return 10


if __name__ == "__main__":
    main()
