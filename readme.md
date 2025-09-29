# Documentação - Sistema de Assinatura Digital RSA

## Visão Geral

Este sistema implementa todas as funcionalidades requeridas no trabalho:
- **Parte I**: Geração de chaves RSA e cifração/decifração com OAEP
- **Parte II**: Assinatura digital com SHA-3
- **Parte III**: Verificação de assinaturas

## Estrutura do Código

### Classe Principal: `RSASignatureSystem`

Contém todos os métodos estáticos necessários para o sistema funcionar.

---

## PARTE I: Geração de Chaves e Cifração

### 1. `miller_rabin(n, k=40)`
**Teste de primalidade de Miller-Rabin**
- Recebe um número `n` e quantidade de rodadas `k`
- Implementa o algoritmo probabilístico Miller-Rabin
- Decompõe n-1 em 2^r × d onde d é ímpar
- Executa k testes com bases aleatórias
- Retorna True se n provavelmente é primo, False caso contrário

### 2. `generate_prime(bits)`
**Geração de números primos**
- Gera candidatos aleatórios de `bits` bits
- Garante que o número seja ímpar e tenha o bit mais significativo setado
- Testa cada candidato com Miller-Rabin
- Retorna o primeiro número primo encontrado

### 3. `extended_gcd(a, b)`
**Algoritmo de Euclides Estendido**
- Calcula o MDC de a e b
- Retorna também os coeficientes de Bézout (x, y) tais que ax + by = gcd(a,b)
- Usado para calcular o inverso modular

### 4. `mod_inverse(e, phi)`
**Inverso Modular**
- Calcula d tal que (e × d) mod phi = 1
- Usa o algoritmo de Euclides estendido
- Essencial para calcular a chave privada

### 5. `generate_keys(bits=1024)`
**Geração do par de chaves RSA**
- Gera dois primos p e q de 1024 bits cada
- Calcula n = p × q e φ(n) = (p-1)(q-1)
- Escolhe e = 65537 (padrão) ou outro coprimo com φ(n)
- Calcula d = e^(-1) mod φ(n)
- Retorna chave pública (e, n) e privada (d, n)

### 6. `mgf1(seed, length, hash_func=hashlib.sha256)`
**Mask Generation Function 1**
- Função auxiliar para o OAEP
- Gera uma máscara pseudoaleatória de tamanho `length`
- Usa função hash iterativamente com contador
- Implementação conforme PKCS#1 v2.1

### 7. `oaep_encode(message, n, hash_func=hashlib.sha256)`
**Codificação OAEP**
- Implementa Optimal Asymmetric Encryption Padding
- Adiciona padding estruturado à mensagem
- Usa MGF1 para mascarar dados e seed
- Estrutura: 0x00 || maskedSeed || maskedDB
- Garante segurança semântica do RSA

### 8. `oaep_decode(encoded_message, n, hash_func=hashlib.sha256)`
**Decodificação OAEP**
- Reverte o processo de encoding
- Desmascara seed e DB usando MGF1
- Valida o hash da label
- Extrai a mensagem original
- Detecta erros de padding

### 9. `rsa_encrypt(message, public_key)` e `rsa_decrypt(ciphertext, private_key)`
**Cifração/Decifração RSA Básica**
- Converte bytes para inteiro
- Aplica operação modular: c = m^e mod n (cifrar) ou m = c^d mod n (decifrar)
- Converte resultado de volta para bytes
- Base para todas as operações criptográficas

### 10. `encrypt_with_oaep(message, public_key)` e `decrypt_with_oaep(ciphertext, private_key)`
**Cifração/Decifração RSA com OAEP**
- Combina OAEP com RSA
- Versão segura para uso em produção
- Encrypt: OAEP encode → RSA encrypt
- Decrypt: RSA decrypt → OAEP decode

---

## PARTE II: Assinatura Digital

### 11. `sha3_hash(data)`
**Cálculo de Hash SHA-3**
- Usa SHA3-256 da biblioteca hashlib
- Recebe dados em bytes
- Retorna digest de 32 bytes
- Hash da mensagem antes de assinar

### 12. `sign_message(message_data, private_key)`
**Assinatura da Mensagem**
- Calcula hash SHA-3 da mensagem
- "Cifra" o hash com a chave privada (operação RSA)
- Na prática: signature = hash^d mod n
- Retorna a assinatura em bytes

### 13. `format_signed_document(message, signature, public_key)`
**Formatação em BASE64**
- Codifica mensagem e assinatura em BASE64
- Inclui chave pública (e, n) para verificação
- Formato estruturado entre delimitadores
- Campos separados por linhas
- Resultado facilmente transportável e armazenável

---

## PARTE III: Verificação

### 14. `parse_signed_document(formatted_doc)`
**Parsing do Documento Assinado**
- Extrai campos do documento formatado
- Decodifica BASE64 da mensagem e assinatura
- Recupera chave pública (e, n)
- Retorna dicionário com todos os componentes

### 15. `verify_signature(message_data, signature, public_key)`
**Verificação da Assinatura**
- "Decifra" a assinatura com a chave pública: hash_decifrado = signature^e mod n
- Calcula hash da mensagem recebida
- Compara os dois hashes
- Remove zeros à esquerda para comparação robusta
- Retorna True se assinatura válida, False caso contrário

---

## Função `main()`

Demonstração completa do sistema:

1. **Geração de chaves**: Cria par RSA de 1024 bits
2. **Criação de mensagem**: Define texto a ser assinado
3. **Hash**: Calcula SHA-3 da mensagem
4. **Assinatura**: Assina com chave privada
5. **Formatação**: Cria documento BASE64
6. **Parsing**: Extrai componentes do documento
7. **Verificação**: Valida assinatura original
8. **Teste de adulteração**: Verifica que mensagem alterada falha
9. **Teste OAEP**: Demonstra cifração/decifração assimétrica

---

## Conformidade com Requisitos

✅ **Geração de chaves**: p e q primos com 1024 bits usando Miller-Rabin  
✅ **RSA com OAEP**: Cifração/decifração assimétrica implementada  
✅ **Hash SHA-3**: Cálculo de hash da mensagem  
✅ **Assinatura**: Cifração do hash com chave privada  
✅ **Formatação BASE64**: Documento estruturado com verificação  
✅ **Parsing**: Extração de componentes do documento  
✅ **Verificação**: Decifração e comparação de hashes  

**Bibliotecas usadas (permitidas)**:
- `hashlib`: Função de hash SHA-3
- `secrets`: Geração de números aleatórios criptograficamente seguros
- `base64`: Codificação BASE64
- `os`, `math.gcd`: Utilitários básicos

**Implementações próprias (obrigatórias)**:
- ✅ Teste de primalidade Miller-Rabin
- ✅ Geração de chaves RSA
- ✅ Cifração/decifração RSA
- ✅ OAEP completo (encode/decode com MGF1)
- ✅ Formatação/parsing de documentos

---

## Como Usar

### Exemplo 1: Assinar um arquivo

```python
# Gerar chaves
keys = RSASignatureSystem.generate_keys(1024)
public_key = keys['public']
private_key = keys['private']

# Ler arquivo
with open('documento.txt', 'rb') as f:
    message = f.read()

# Assinar
signature = RSASignatureSystem.sign_message(message, private_key)

# Formatar e salvar
signed_doc = RSASignatureSystem.format_signed_document(message, signature, public_key)
with open('documento.signed', 'w') as f:
    f.write(signed_doc)
```

### Exemplo 2: Verificar assinatura

```python
# Ler documento assinado
with open('documento.signed', 'r') as f:
    signed_doc = f.read()

# Fazer parsing
parsed = RSASignatureSystem.parse_signed_document(signed_doc)

# Verificar
public_key = (parsed['public_key_e'], parsed['public_key_n'])
is_valid = RSASignatureSystem.verify_signature(
    parsed['message'],
    parsed['signature'],
    public_key
)

print("Válido!" if is_valid else "Inválido!")
```

### Exemplo 3: Cifrar com OAEP

```python
message = b"Mensagem secreta"
encrypted = RSASignatureSystem.encrypt_with_oaep(message, public_key)
decrypted = RSASignatureSystem.decrypt_with_oaep(encrypted, private_key)
assert message == decrypted
```

---

## Notas Técnicas

### Segurança
- Números primos de 1024 bits conforme especificado
- Miller-Rabin com 40 rodadas (probabilidade de erro < 2^-80)
- OAEP previne ataques de texto cifrado escolhido
- SHA-3 resistente a colisões

### Performance
- Geração de chaves pode levar alguns segundos (busca por primos grandes)
- Operações de assinatura/verificação são rápidas (exponenciação modular eficiente)
- OAEP adiciona overhead mínimo

### Limitações
- Tamanho máximo da mensagem para OAEP: k - 2×hlen - 2 bytes
- Para mensagens grandes, assinar o hash (implementado) em vez de cifrar tudo
- Chaves devem ser mantidas em segredo (private_key nunca deve ser compartilhada)