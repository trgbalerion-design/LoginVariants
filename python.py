data = [[3, 20],
        [7, 35],
        [11, 41],
        [20, 36],
        [19, None],
        [28, None]]

n = len(data[0])          # 3 ta vazn: w0, w1, w2
w = []
for i in range(n):
    w.append(float(input(f"w{i} ni kiriting: ")))
g = float(input("g (o'rganish tezligi) ni kiriting: "))
e = float(input("e ni kiriting: "))

# faqat y si ma'lum qatorlar bilan o'qitamiz
train = []                     
for row in data:                
    if row[-1] is not None:     
        train.append(row)       
N = len(train)                  

def yp(row, w):
    res = w[0]                          # w0 (x0 = 1)
    for i in range(len(w) - 1):
        res += row[i] * w[i + 1]        # w1*x1 + w2*x2
    return res


def error(w):
    s = 0
    for row in train:
        s += (yp(row, w) - row[-1]) ** 2
    return s / N


E_old = error(w)

while True:
    grads = [0] * len(w)  

    # (2/N) * sum((yp - y) * x_j)
    for row in train:
        d = yp(row, w) - row[-1]
        grads[0] += d * 1               # w0 uchun x0 = 1
        for j in range(1, len(w)):
            grads[j] += d * row[j - 1]  # w1 uchun x1, w2 uchun x2

    for j in range(len(w)):
        grads[j] *= 2 / N

    # hamma vaznlarni bir vaqtda yangilash
    for j in range(len(w)):
        w[j] = w[j] - g * grads[j]

    E_new = error(w)

    if abs(E_old - E_new) < e:          # |Ei - E(i+1)| < e
        break
    E_old = E_new

print("Vaznlar:", w)
print("Xatolik:", E_new)

# y noma'lum qator uchun bashorat
for row in data:
    if row[-1] is None:
        print("Bashorat:", yp(row, w))
