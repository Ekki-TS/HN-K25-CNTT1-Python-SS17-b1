raw_logs = []
processed_logs = []


def clean_raw_logs(raw_input):
    """
    Làm sạch chuỗi log thô bằng cách loại bỏ ký tự đặc biệt và tách thành danh sách.

    Args:
        raw_input (str): Chuỗi log thô, các dòng cách nhau bởi dấu chấm phẩy ';'.

    Returns:
        list: Danh sách các dòng log đã được làm sạch và strip khoảng trắng.
    """
    translation_table = str.maketrans("", "", "!@#$")
    cleaned_string = raw_input.translate(translation_table)
    result = [log.strip() for log in cleaned_string.split(";") if log.strip()]
    return result


def filter_critical_logs(logs):
    """
    Lọc và trả về các dòng log chứa từ khóa ERROR hoặc CRITICAL.

    Args:
        logs (list): Danh sách các dòng log đã làm sạch.

    Returns:
        list: Danh sách các dòng log có mức độ nguy hiểm cao.
    """
    return [log for log in logs if "ERROR" in log.upper() or "CRITICAL" in log.upper()]


def is_ip_address(token):
    """
    Xác định xem một chuỗi token có phải địa chỉ IP hợp lệ (IPv4) hay không.

    Args:
        token (str): Chuỗi cần kiểm tra.

    Returns:
        bool: True nếu token có dạng IPv4, False nếu ngược lại.
    """
    parts = token.split(".")
    return len(parts) == 4 and all(part.isdigit() for part in parts)


def mask_ip_addresses(logs):
    """
    Che giấu 2 dải số cuối của địa chỉ IP trong mỗi dòng log.

    Args:
        logs (list): Danh sách log cần mã hóa.

    Returns:
        list: Danh sách log đã được che giấu địa chỉ IP.
    """
    masked_logs = []
    for log in logs:
        masked_tokens = [
            ".".join(token.split(".")[:2]) + ".*.*" if is_ip_address(token) else token
            for token in log.split()
        ]
        masked_logs.append(" ".join(masked_tokens))
    return masked_logs

def handle_option_1():
    global raw_logs
    print("\n--- NẠP DỮ LIỆU LOG ---")
    raw_input = input("Nhập chuỗi log thô (cách nhau bởi dấu ;): ")
    raw_logs = clean_raw_logs(raw_input)
    print(f"Đã làm sạch và lưu {len(raw_logs)} dòng log vào hệ thống.")


def handle_option_2():
    global processed_logs
    if len(raw_logs) == 0:
        print("Chưa có dữ liệu log")
        return

    print("\n--- LỌC CẢNH BÁO ---")
    processed_logs = filter_critical_logs(raw_logs)

    if len(processed_logs) == 0:
        print("Không tìm thấy cảnh báo nguy hiểm nào.")
    else:
        print(f"Tìm thấy {len(processed_logs)} cảnh báo nguy hiểm:")
        for log in processed_logs:
            print(f"- {log}")


def handle_option_3():
    if len(raw_logs) == 0:
        print("Chưa có dữ liệu log")
        return
    if len(processed_logs) == 0:
        print("Chưa có log cảnh báo, vui lòng thực hiện chức năng 2 trước.")
        return

    print("\n--- MÃ HÓA IP ---")
    masked = mask_ip_addresses(processed_logs)
    print("Báo cáo log an toàn:")
    for idx, log in enumerate(masked, start=1):
        print(f"{idx}. {log}")


def main():
    while True:
        print("\n============= SECURITY LOG ANALYZER =============")
        print("1. Nhập và làm sạch dữ liệu Log thô")
        print("2. Lọc các Log cảnh báo mức độ cao (ERROR/CRITICAL)")
        print("3. Mã hóa địa chỉ IP (Masking)")
        print("4. Đóng hệ thống")
        print("=================================================")        
        choice = input("Chọn chức năng (1-4): ").strip()

        if choice == "1":
            handle_option_1()
        elif choice == "2":
            handle_option_2()
        elif choice == "3":
            handle_option_3()
        elif choice == "4":
            print("\nĐã đóng hệ thống. Tạm biệt!")
            break
        else:
            print("Lựa chọn không hợp lệ. Vui lòng chọn từ 1 đến 4.")

main()