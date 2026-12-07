# Post-quantum questions for vendors

Send these to the vendors you can't scan: SaaS tools, appliances, managed services.
Record each answer in `vendor-answers.csv` (copy it into your results folder).

Based on the joint ASD, CISA and NSA guide
[Post-quantum questions to ask your vendors](https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors).

1. Which algorithms does your product use today for key exchange and for digital signatures?
2. Do you use P-256, Ed25519 or X25519 anywhere? Where?
3. Do you support post-quantum key exchange (for example ML-KEM, or hybrid X25519MLKEM768) today? If not, by when?
4. Do you support post-quantum signatures (for example ML-DSA) today? If not, by when?
5. Can customers choose or change the algorithms?
6. How do you sign firmware and software updates, and can that be changed in the field?
7. Which of your own suppliers does your answer depend on?

Start with the vendors that matter most: SSO, VPN, firewall, email, payroll, and anything that holds customer data.
A vague answer is still an answer. Note it, and plan around that product.
