"""
SECURITY LOG ANALYZER

Chức năng:
1. Nhập và làm sạch log thô.
2. Lọc log ERROR/CRITICAL bằng List Comprehension.
3. Mã hóa địa chỉ IP.
4. Thoát chương trình.
"""

# Biến toàn cục
raw_logs = []
processed_logs = []


def clean_logs(log_text):
    """
    Làm sạch chuỗi log đầu vào.

    - Loại bỏ các ký tự ! @ # $
    - Tách nhiều log bằng dấu ';'

    Args:
        log_text (str): Chuỗi log thô.

    Returns:
        list: Danh sách log đã làm sạch.
    """
    translation_table = str.maketrans("", "", "!@#$")
    cleaned_text = log_text.translate(translation_table)

    logs = [log.strip() for log in cleaned_text.split(";") if log.strip()]

    return logs


def filter_danger_logs():
    """
    Lọc các log chứa ERROR hoặc CRITICAL.

    Sử dụng List Comprehension.

    Returns:
        list: Danh sách log nguy hiểm.
    """
    global processed_logs

    processed_logs = [
        log for log in raw_logs
        if "ERROR" in log.upper()
        or "CRITICAL" in log.upper()
    ]

    return processed_logs


def mask_ip_logs():
    """
    Mã hóa 2 octet cuối của địa chỉ IP.

    Ví dụ:
    192.168.1.1 -> 192.168.*.*

    Returns:
        list: Danh sách log đã mã hóa IP.
    """
    masked_logs = []

    for log in processed_logs:
        words = log.split()

        new_words = []

        for word in words:
            if "." in word:
                parts = word.split(".")

                if len(parts) == 4:
                    masked_ip = ".".join(parts[:2] + ["*", "*"])
                    new_words.append(masked_ip)
                else:
                    new_words.append(word)
            else:
                new_words.append(word)

        masked_logs.append(" ".join(new_words))

    return masked_logs


def display_menu():
    """
    Hiển thị menu hệ thống.
    """
    print("\n============= SECURITY LOG ANALYZER =============")
    print("1. Nhập và làm sạch dữ liệu Log thô")
    print("2. Lọc các Log cảnh báo mức độ cao (ERROR/CRITICAL)")
    print("3. Mã hóa địa chỉ IP (Masking)")
    print("4. Đóng hệ thống")
    print("=================================================")


def main():
    """
    Hàm điều khiển chính của chương trình.
    """
    global raw_logs

    while True:
        display_menu()

        choice = input("Chọn chức năng (1-4): ")

        if choice == "1":
            print("\n--- NẠP DỮ LIỆU LOG ---")

            log_input = input(
                "Nhập chuỗi log thô (cách nhau bởi dấu ';'): "
            )

            raw_logs = clean_logs(log_input)

            print(
                f"Đã làm sạch và lưu {len(raw_logs)} dòng log vào hệ thống."
            )

        elif choice == "2":
            print("\n--- LỌC CẢNH BÁO ---")

            if not raw_logs:
                print("Chưa có dữ liệu log, vui lòng thực hiện chức năng 1"
                )
                continue

            danger_logs = filter_danger_logs()

            if danger_logs:
                print(
                    f"Tìm thấy {len(danger_logs)} cảnh báo nguy hiểm:"
                )

                for log in danger_logs:
                    print("-", log)
            else:
                print("Không tìm thấy cảnh báo nguy hiểm.")

        elif choice == "3":
            print("\n--- MÃ HÓA IP ---")

            if not raw_logs:
                print(
                    "Chưa có dữ liệu log, vui lòng thực hiện chức năng 1"
                )
                continue

            safe_logs = mask_ip_logs()

            if safe_logs:
                print("Báo cáo log an toàn:")

                for index, log in enumerate(safe_logs, start=1):
                    print(f"{index}. {log}")
            else:
                print("Không có log nguy hiểm để mã hóa.")

        elif choice == "4":
            print("Đóng hệ thống. Tạm biệt!")
            break

        else:
            print("Lựa chọn không hợp lệ. Vui lòng chọn từ 1 đến 4.")


if __name__ == "__main__":
    main()
