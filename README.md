# VigiaCloud

MVP de um portal web para gestão de achados de segurança em nuvem e acompanhamento da remediação.
Projeto Integrador I (CEUB, 2026), Atividade Curricular de Extensão.

- Painel por severidade, prazos vencidos e situação por cliente
- Importação de resultados do Prowler (JSON), com detecção de novos, repetidos e resolvidos
- Ciclo de status com evidência obrigatória para "Corrigido" e trilha de auditoria
- Perfis de consultora e de cliente, com isolamento entre clientes
- Cadastro de clientes e contas de nuvem, solicitações e relatório imprimível

HTML, CSS e JavaScript puros. Os dados ficam no `localStorage` do navegador; as empresas são fictícias.
